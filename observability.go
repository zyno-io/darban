package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/net/http/httpguts"
)

// The outcome of a request: who decided its response. Every value is a
// metric label, so the set is closed.
const (
	outcomeUpstream      = "upstream"
	outcomeUpstreamError = "upstream_error"
	outcomeAuthMissing   = "auth_missing"
	outcomeAuthDenied    = "auth_denied"
	outcomeAuthThrottled = "auth_throttled"
	outcomeAuthError     = "auth_error"
	outcomeNoRoute       = "no_route"
	outcomeUnavailable   = "unavailable"
	outcomePreflight     = "preflight"
	outcomeCORSDenied    = "cors_denied"
	outcomeSpec          = "spec"
	// outcomeClientClosed is a request the caller abandoned before its
	// response was done; it is recorded as status 499 and nothing is sent.
	outcomeClientClosed = "client_closed"
	// outcomeOther is the default: whatever else the gateway answers itself.
	outcomeOther = "other"
)

// noService labels a request no service was identified for.
const noService = "none"

// maxLoggedValue caps every caller-controlled string in the access log.
const maxLoggedValue = 256

var requestDurationBuckets = []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30}

// observer holds the gateway's metrics and its access logger. Every gateway
// of a process shares one, so a bindings reload keeps the counts; the access
// log settings are read from the bindings of the gateway that served the
// request. A nil observer records nothing.
type observer struct {
	registry *prometheus.Registry
	access   *accessLog

	requests *prometheus.CounterVec
	inFlight *prometheus.GaugeVec
	duration *prometheus.HistogramVec
	authz    *prometheus.HistogramVec
	aliases  *prometheus.CounterVec
	dropped  prometheus.Counter
	// statusOnce guards the one-time registration of the status collector.
	statusOnce sync.Once
	// unserved is the in-flight gauge of requests with no service yet.
	unserved prometheus.Gauge
}

// codeLabels holds the label of every status code a handler can write, so
// finishing a request allocates no string.
var codeLabels = func() (labels [600]string) {
	for code := range labels {
		labels[code] = strconv.Itoa(code)
	}
	return labels
}()

func codeLabel(code int) string {
	if code >= 0 && code < len(codeLabels) {
		return codeLabels[code]
	}
	return strconv.Itoa(code)
}

func newObserver(logs io.Writer) *observer {
	o := &observer{
		registry: prometheus.NewRegistry(),
		access:   newAccessLog(logs, accessLogQueueSize),
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "darban_requests_total",
			Help: "Requests finished, by the service that owns them, who decided the response, and its status code.",
		}, []string{"service", "outcome", "code"}),
		inFlight: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "darban_requests_in_flight",
			Help: "Requests being served now. An open SSE or WebSocket stream counts until it closes.",
		}, []string{"service"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "darban_request_duration_seconds",
			Help:    "Seconds until the response status was written, not until the body ended.",
			Buckets: requestDurationBuckets,
		}, []string{"service", "outcome"}),
		authz: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "darban_authz_duration_seconds",
			Help:    "Seconds the authorizer took to answer, by allowed, denied, throttled, error or client_closed (the caller left first).",
			Buckets: requestDurationBuckets,
		}, []string{"result"}),
		aliases: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "darban_alias_requests_total",
			Help: "Requests each alias routed.",
		}, []string{"service", "method", "path"}),
		dropped: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "darban_access_log_dropped_total",
			Help: "Access log lines dropped because the log writer fell behind and its queue was full, or a write to the log failed.",
		}),
	}
	o.registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		o.requests, o.inFlight, o.duration, o.authz, o.aliases, o.dropped)
	o.access.lost = func(n int) { o.dropped.Add(float64(n)) }
	o.unserved = o.inFlight.WithLabelValues(noService)
	return o
}

// handler serves the metrics in the Prometheus text format.
func (o *observer) handler() http.Handler {
	return promhttp.HandlerFor(o.registry, promhttp.HandlerOpts{})
}

// metricsMux is the whole surface of the metrics listener: GET /metrics and
// nothing else. It is its own port so that a scraper's network access never
// reaches the admin port's /drain.
func (o *observer) metricsMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", o.handler())
	return mux
}

// setOutput points the access log at another writer. It must run before the
// first request is served.
func (o *observer) setOutput(out io.Writer) {
	o.access = newAccessLog(out, accessLogQueueSize)
	o.access.lost = func(n int) { o.dropped.Add(float64(n)) }
}

// close drains the access log queue and flushes it, giving up after timeout
// so a stuck stdout cannot hold up the exit.
func (o *observer) close(timeout time.Duration) {
	if o != nil {
		o.access.close(timeout)
	}
}

// aliasRequest counts a request an alias routed.
func (o *observer) aliasRequest(alias *routeAlias) {
	if o != nil {
		o.aliases.WithLabelValues(alias.owner, alias.key.method, alias.key.path).Inc()
	}
}

// authzResult observes one authorizer call. status is 0 for an allowed
// request, and otherwise the status the gateway answers with. abandoned is
// set when the caller left, which is not the authorizer's failure.
func (o *observer) authzResult(status int, abandoned bool, took time.Duration) {
	if o == nil {
		return
	}
	result := "error"
	switch {
	case abandoned:
		result = outcomeClientClosed
	case status == 0:
		result = "allowed"
	case status == http.StatusUnauthorized, status == http.StatusForbidden:
		result = "denied"
	case status == http.StatusTooManyRequests:
		result = "throttled"
	}
	o.authz.WithLabelValues(result).Observe(took.Seconds())
}

type observationKey struct{}

// requestObservation is what one request records: the service and outcome
// the routing decides, and, as the response writer, the status, the body
// bytes and when the status was written. It is one value, so a request pays
// for one allocation. Only the handler goroutine touches it.
type requestObservation struct {
	http.ResponseWriter
	obs      *observer
	start    time.Time
	service  string
	inFlight prometheus.Gauge
	outcome  string
	route    string
	// identity is the authorizer's answer, set when the gateway authorized the
	// request. The caller's own headers never reach it.
	identity http.Header
	status   int
	bytes    int64
	// headerAt is when the status was written; zero while it is not.
	headerAt time.Time
	hijacked bool
	// completed is set once serve returns normally.
	completed bool
}

func observationOf(r *http.Request) *requestObservation {
	o, _ := r.Context().Value(observationKey{}).(*requestObservation)
	return o
}

// setService names the service that owns the request; the in-flight count
// moves to it from the one for no service.
func (o *requestObservation) setService(name string) {
	if o == nil || name == "" || name == o.service {
		return
	}
	o.inFlight.Dec()
	o.service, o.inFlight = name, o.obs.inFlight.WithLabelValues(name)
	o.inFlight.Inc()
}

func (o *requestObservation) setOutcome(outcome string) {
	if o != nil {
		o.outcome = outcome
	}
}

func (o *requestObservation) setRoute(route string) {
	if o != nil {
		o.route = route
	}
}

func (o *requestObservation) setIdentity(headers http.Header) {
	if o != nil {
		o.identity = headers
	}
}

// reject answers a request with a status of the gateway's own.
func reject(w http.ResponseWriter, r *http.Request, status int, outcome string) {
	observationOf(r).setOutcome(outcome)
	writeStatus(w, status)
}

func (o *requestObservation) wrote(status int) {
	if o.status == 0 {
		o.status, o.headerAt = status, time.Now()
	}
}

func (o *requestObservation) WriteHeader(code int) {
	// An informational status does not end the response, except 101, which
	// does.
	if code < 100 || code >= 200 || code == http.StatusSwitchingProtocols {
		o.wrote(code)
	}
	o.ResponseWriter.WriteHeader(code)
}

func (o *requestObservation) Write(p []byte) (int, error) {
	o.wrote(http.StatusOK)
	n, err := o.ResponseWriter.Write(p)
	o.bytes += int64(n)
	return n, err
}

// ReadFrom keeps the underlying writer's own copy path, such as a sendfile
// to the connection, while counting what it moves.
func (o *requestObservation) ReadFrom(src io.Reader) (int64, error) {
	o.wrote(http.StatusOK)
	var n int64
	var err error
	if from, ok := o.ResponseWriter.(io.ReaderFrom); ok {
		n, err = from.ReadFrom(src)
	} else {
		n, err = io.Copy(struct{ io.Writer }{o.ResponseWriter}, src)
	}
	o.bytes += n
	return n, err
}

// FlushError reports a failed flush as the underlying writer does, which
// httputil.ReverseProxy uses to notice a caller that went away.
func (o *requestObservation) FlushError() error {
	o.wrote(http.StatusOK)
	return http.NewResponseController(o.ResponseWriter).Flush()
}

func (o *requestObservation) Flush() { _ = o.FlushError() }

// Hijack hands the connection over for a WebSocket or another upgrade.
// httputil.ReverseProxy writes the 101 itself, so the status is recorded here.
func (o *requestObservation) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(o.ResponseWriter).Hijack()
	if err == nil {
		o.hijacked = true
		o.wrote(http.StatusSwitchingProtocols)
	}
	return conn, rw, err
}

// Unwrap lets http.ResponseController reach what the wrapper does not
// implement, such as the connection deadlines.
func (o *requestObservation) Unwrap() http.ResponseWriter { return o.ResponseWriter }

// handle serves a request and records it: the metrics, and an access log
// line unless the bindings turn it off. It runs once per request, around
// serve.
func (g *gateway) handle(active *snapshot, w http.ResponseWriter, r *http.Request) {
	if g.obs == nil {
		g.serve(active, w, r)
		return
	}
	o := &requestObservation{ResponseWriter: w, obs: g.obs, start: time.Now(), service: noService, inFlight: g.obs.unserved, outcome: outcomeOther}
	o.inFlight.Inc()
	// Deferred, so a handler aborted with http.ErrAbortHandler, as a broken
	// stream is, still counts. There is no recover: the panic goes on to
	// net/http, which closes the connection.
	defer o.finish(g, r)
	g.serve(active, o, r.WithContext(context.WithValue(r.Context(), observationKey{}, o)))
	// Not reached when serve panics, which is how finish tells an aborted
	// response from a finished one.
	o.completed = true
}

// abandon records a request whose caller left: status 499, and nothing is
// written, since there is no one to read it.
func abandon(w http.ResponseWriter, r *http.Request, status int) {
	if o := observationOf(r); o != nil {
		o.outcome = outcomeClientClosed
		o.wrote(statusClientClosed)
	}
	// Go also cancels the context of a client that only half-closed and is
	// still reading, so it still gets the real status rather than the empty
	// 200 a handler that writes nothing sends. The first recorded status,
	// 499, stays in the metrics and log.
	writeStatus(w, status)
}

// statusClientClosed is nginx's code for a caller that closed the
// connection. It is only ever recorded, never sent.
const statusClientClosed = 499

func (o *requestObservation) finish(g *gateway, r *http.Request) {
	end := time.Now()
	o.inFlight.Dec()
	status := o.status
	if !o.completed {
		// serve did not return: the response was cut short after its status,
		// or before one. Who ended it is the caller if it is gone, and the
		// upstream otherwise; no status stays 0.
		o.outcome = outcomeUpstreamError
		if r.Context().Err() != nil {
			o.outcome = outcomeClientClosed
		}
	} else if status == 0 {
		status = http.StatusOK
	}
	if o.headerAt.IsZero() {
		o.headerAt = end
	}
	o.obs.requests.WithLabelValues(o.service, o.outcome, codeLabel(status)).Inc()
	o.obs.duration.WithLabelValues(o.service, o.outcome).Observe(o.headerAt.Sub(o.start).Seconds())
	if config := g.bindings.AccessLog; config.enabled() {
		o.log(g, config, r, status, end.Sub(o.start))
	}
}

// log queues the access log line. It never reads the query string, and
// reads only the request headers the bindings list. The queue takes a
// small struct and the writer goroutine encodes it, so the request path
// takes no lock and never waits on stdout.
func (o *requestObservation) log(g *gateway, config accessLogConfig, r *http.Request, status int, took time.Duration) {
	entry := accessEntry{
		at: time.Now(), method: clip(r.Method), host: clip(r.Host), route: o.route,
		service: o.service, outcome: o.outcome, status: status, bytes: o.bytes, took: took,
		clientIP: g.bindings.ClientIP.clientIP(r), aborted: !o.completed,
		requestHeaders: headerValues(config.RequestHeaders, r.Header),
	}
	if r.Method == http.MethodHead {
		// A HEAD is served as a GET upstream, but the caller was sent no body.
		entry.bytes = 0
	}
	if o.route == "" {
		entry.path = clip(r.URL.EscapedPath())
	}
	if o.identity != nil {
		entry.identity = headerValues(config.IdentityHeaders, o.identity)
	}
	o.obs.enqueue(entry)
}

// headerValue is one logged header: its name and first value, clipped.
type headerValue struct{ name, value string }

// headerValues returns the listed headers that are present, first value
// only.
func headerValues(names []string, headers http.Header) []headerValue {
	var items []headerValue
	for _, name := range names {
		if values := headers[name]; len(values) > 0 {
			items = append(items, headerValue{name, clip(values[0])})
		}
	}
	return items
}

// clip cuts a caller-controlled value to maxLoggedValue bytes, on a
// character boundary.
func clip(value string) string {
	if len(value) <= maxLoggedValue {
		return value
	}
	cut := maxLoggedValue
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut]
}

// accessLogConfig configures the access log. Enabled defaults to true.
// RequestHeaders are logged as the caller sent them; IdentityHeaders, which
// authorization.responseHeaders must list, from the authorizer's answer.
type accessLogConfig struct {
	Enabled         *bool
	RequestHeaders  []string
	IdentityHeaders []string
}

func (c accessLogConfig) enabled() bool { return c.Enabled == nil || *c.Enabled }

// neverLogged are request headers that carry credentials.
var neverLogged = []string{"Authorization", "Cookie", "Proxy-Authorization", "Set-Cookie"}

// validate checks the header names and canonicalizes them in place. It runs
// after the authorization settings, whose names are canonical.
func (c *accessLogConfig) validate(authorization authorizationConfig) error {
	for i, name := range c.RequestHeaders {
		if !httpguts.ValidHeaderFieldName(name) {
			return fmt.Errorf("invalid accessLog.requestHeaders entry %q", name)
		}
		name = http.CanonicalHeaderKey(name)
		if slices.Contains(neverLogged, name) {
			return fmt.Errorf("accessLog.requestHeaders cannot name %q, which carries credentials", name)
		}
		// A caller can send these too, and the log would show its copy as if
		// the authorizer had vouched for it; identityHeaders is the way to
		// log an identity.
		if authorization.identityHeader(name) {
			return fmt.Errorf("accessLog.requestHeaders cannot name %q, an identity header (a response header or under a stripped prefix); use identityHeaders", name)
		}
		c.RequestHeaders[i] = name
	}
	for i, name := range c.IdentityHeaders {
		if !httpguts.ValidHeaderFieldName(name) {
			return fmt.Errorf("invalid accessLog.identityHeaders entry %q", name)
		}
		name = http.CanonicalHeaderKey(name)
		if !slices.Contains(authorization.ResponseHeaders, name) {
			return fmt.Errorf("accessLog.identityHeaders entry %q must be one of authorization.responseHeaders", name)
		}
		c.IdentityHeaders[i] = name
	}
	c.RequestHeaders = slices.Compact(slices.Sorted(slices.Values(c.RequestHeaders)))
	c.IdentityHeaders = slices.Compact(slices.Sorted(slices.Values(c.IdentityHeaders)))
	return nil
}
