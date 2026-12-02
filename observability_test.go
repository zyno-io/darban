package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// logLines returns the access log lines written so far.
func logLines(t *testing.T, logs *lockedBuffer) []map[string]any {
	t.Helper()
	var lines []map[string]any
	for _, text := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if text == "" {
			continue
		}
		var line map[string]any
		if err := json.Unmarshal([]byte(text), &line); err != nil {
			t.Fatalf("log line %q: %v", text, err)
		}
		lines = append(lines, line)
	}
	return lines
}

const streamContract = `openapi: 3.1.0
paths:
  /events:
    get:
      operationId: events
      security: []
      x-darban-policy: anonymous
      responses: {'200': {description: OK}}
  /ws:
    get:
      operationId: socket
      security: []
      x-darban-policy: anonymous
      responses: {'101': {description: Switching Protocols}}
components:
  securitySchemes:
    account: {type: http, scheme: bearer}
`

// obsRig serves shop and sales with aliases, a dead service whose backend is
// down, a bound service without a contract, and a stream service, with an
// authorizer whose answer the caller's Authorization picks.
type obsRig struct {
	t       *testing.T
	h       *skipHarness
	logs    *lockedBuffer
	backend *httptest.Server
	stream  *httptest.Server
	// release ends the stream backend's /events response.
	release chan struct{}
}

func newObsRig(t *testing.T, options ...func(*upstreamBindings)) *obsRig {
	t.Helper()
	r := &obsRig{t: t, logs: new(lockedBuffer), release: make(chan struct{})}
	r.backend = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	dead.Close()
	r.stream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Upgrade") == "websocket" {
			conn, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			rw.Flush()
			io.Copy(conn, rw)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-r.release:
		case <-q.Context().Done():
		}
		io.WriteString(w, "data: two\n\n")
	}))
	authz := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.Header.Get("Authorization") {
		case "Bearer deny":
			w.WriteHeader(http.StatusUnauthorized)
		case "Bearer forbid":
			w.WriteHeader(http.StatusForbidden)
		case "Bearer throttle":
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
		case "Bearer boom":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.Header().Set("X-Id", "verified")
			if q.Header.Get("Authorization") != "Bearer partial" {
				w.Header().Set("X-Tid", "t-9")
			}
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(r.backend.Close)
	t.Cleanup(r.stream.Close)
	t.Cleanup(authz.Close)
	t.Cleanup(func() {
		select {
		case <-r.release:
		default:
			close(r.release)
		}
	})
	bindings := upstreamBindings{
		Hostname: "api.example.net", Authz: authz.URL, BrowserOrigins: []string{"https://app.example.net"},
		Authorization: authorizationConfig{Path: "/authz", ResponseHeaders: []string{"X-Id", "X-Tid"}},
		AccessLog:     accessLogConfig{RequestHeaders: []string{"User-Agent", "X-Zs-Masq-Aid"}, IdentityHeaders: []string{"X-Id", "X-Tid"}},
		OpenAPI:       openAPIConfig{YAMLPath: "/openapi.yaml"},
		ClientIP:      clientIPConfig{TrustedProxies: []string{"192.0.2.0/24"}},
		Services: map[string]serviceBinding{
			"shop":   {Prefix: "/shop", Origin: r.backend.URL},
			"sales":  {Prefix: "/sales", Origin: r.backend.URL},
			"dead":   {Prefix: "/dead", Origin: dead.URL},
			"gone":   {Prefix: "/gone", Origin: r.backend.URL},
			"stream": {Prefix: "/stream", Origin: r.stream.URL},
		},
	}
	for _, option := range options {
		option(&bindings)
	}
	if err := bindings.ClientIP.validate(); err != nil {
		t.Fatal(err)
	}
	if err := bindings.AccessLog.validate(bindings.Authorization); err != nil {
		t.Fatal(err)
	}
	validateServices(t, bindings)
	r.h = newSkipHarness(t, bindings)
	r.h.g.obs.logger = slog.New(slog.NewJSONHandler(r.logs, nil))
	r.h.apply(
		registration{serviceName: "shop", openAPI: shopAliasContract, rewrites: shopRewrites},
		registration{serviceName: "sales", openAPI: salesAliasContract, rewrites: "[]"},
		registration{serviceName: "dead", openAPI: anonymousContract("/ping", "ping"), rewrites: "[]"},
		registration{serviceName: "stream", openAPI: streamContract, rewrites: "[]"},
	)
	return r
}

// do sends a request through the gateway's handler and returns the status
// and the one log line it wrote.
func (r *obsRig) do(method, host, target string, headers http.Header) (int, map[string]any) {
	r.t.Helper()
	before := len(logLines(r.t, r.logs))
	req := httptest.NewRequest(method, target, nil)
	req.Host = host
	req.RemoteAddr = "192.0.2.10:4444"
	for name, values := range headers {
		req.Header[name] = values
	}
	res := httptest.NewRecorder()
	r.h.g.handle(r.h.active.Load(), res, req)
	lines := logLines(r.t, r.logs)
	if len(lines) != before+1 {
		r.t.Fatalf("%s %s wrote %d log lines, want 1", method, target, len(lines)-before)
	}
	return res.Code, lines[before]
}

// sample is the value of the series of a metric whose labels include want:
// a counter or gauge value, or a histogram's observation count.
func (r *obsRig) sample(name string, want map[string]string) float64 {
	r.t.Helper()
	families, err := r.h.g.obs.registry.Gather()
	if err != nil {
		r.t.Fatal(err)
	}
	var total float64
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, metric := range family.Metric {
			labels := map[string]string{}
			for _, pair := range metric.Label {
				labels[pair.GetName()] = pair.GetValue()
			}
			match := true
			for key, value := range want {
				match = match && labels[key] == value
			}
			if !match {
				continue
			}
			switch family.GetType() {
			case dto.MetricType_COUNTER:
				total += metric.Counter.GetValue()
			case dto.MetricType_GAUGE:
				total += metric.Gauge.GetValue()
			case dto.MetricType_HISTOGRAM:
				total += float64(metric.Histogram.GetSampleCount())
			}
		}
	}
	return total
}

func (r *obsRig) histogramSum(name string, want map[string]string) float64 {
	r.t.Helper()
	families, _ := r.h.g.obs.registry.Gather()
	var total float64
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, metric := range family.Metric {
			match := true
			for _, pair := range metric.Label {
				if value, ok := want[pair.GetName()]; ok && value != pair.GetValue() {
					match = false
				}
			}
			if match {
				total += metric.Histogram.GetSampleSum()
			}
		}
	}
	return total
}

func bearer(value string) http.Header { return http.Header{"Authorization": {"Bearer " + value}} }

func TestEveryOutcomeIsCountedAndLogged(t *testing.T) {
	r := newObsRig(t)
	const api = "api.example.net"
	preflight := func(origin string) http.Header {
		return http.Header{"Origin": {origin}, "Access-Control-Request-Method": {"GET"}}
	}
	for _, test := range []struct {
		name, method, host, target string
		headers                    http.Header
		status                     int
		outcome, service           string
		// route is the logged route template; empty means the path is logged
		route, path string
	}{
		{"upstream", "GET", api, "/shop/items/7", nil, 418, "upstream", "shop", "/shop/items/{id}", ""},
		{"authorized upstream", "POST", api, "/shop/items/7", bearer("ok"), 418, "upstream", "shop", "/shop/items/{id}", ""},
		{"upstream error", "GET", api, "/dead/ping", nil, 502, "upstream_error", "dead", "/dead/ping", ""},
		{"auth missing", "GET", api, "/shop/tabs/1/receipt", nil, 401, "auth_missing", "shop", "/shop/tabs/{tabId}/receipt", ""},
		{"auth denied 401", "GET", api, "/shop/tabs/1/receipt", bearer("deny"), 401, "auth_denied", "shop", "/shop/tabs/{tabId}/receipt", ""},
		{"auth denied 403", "GET", api, "/shop/tabs/1/receipt", bearer("forbid"), 403, "auth_denied", "shop", "/shop/tabs/{tabId}/receipt", ""},
		{"auth throttled", "GET", api, "/shop/tabs/1/receipt", bearer("throttle"), 429, "auth_throttled", "shop", "/shop/tabs/{tabId}/receipt", ""},
		{"auth error", "GET", api, "/shop/tabs/1/receipt", bearer("boom"), 503, "auth_error", "shop", "/shop/tabs/{tabId}/receipt", ""},
		{"header too large", "GET", api, "/shop/tabs/1/receipt", bearer(strings.Repeat("a", 9000)), 431, "other", "shop", "/shop/tabs/{tabId}/receipt", ""},
		{"unknown host", "GET", "evil.example.org", "/shop/items/7", nil, 404, "no_route", "none", "", "/shop/items/7"},
		{"unknown path", "GET", api, "/shop/nope", nil, 404, "no_route", "shop", "", "/shop/nope"},
		{"unknown prefix", "GET", api, "/nowhere/x", nil, 404, "no_route", "none", "", "/nowhere/x"},
		{"non-canonical path", "GET", api, "/shop/items/../x", nil, 404, "no_route", "shop", "", "/shop/items/../x"},
		{"internal operation", "GET", api, "/shop/secret/1", nil, 404, "no_route", "shop", "", "/shop/secret/1"},
		{"alias that does not reach", "GET", api, "/shop/public/secret/1", nil, 404, "no_route", "shop", "", "/shop/public/secret/1"},
		{"no contract", "GET", api, "/gone/x", nil, 503, "unavailable", "gone", "", "/gone/x"},
		{"preflight", "OPTIONS", api, "/shop/tabs/1/receipt", preflight("https://app.example.net"), 204, "preflight", "shop", "/shop/tabs/{tabId}/receipt", ""},
		{"cors denied", "OPTIONS", api, "/shop/tabs/1/receipt", preflight("https://evil.example.org"), 403, "cors_denied", "shop", "/shop/tabs/{tabId}/receipt", ""},
		{"spec", "GET", api, "/openapi.yaml", nil, 200, "spec", "none", "", "/openapi.yaml"},
	} {
		t.Run(test.name, func(t *testing.T) {
			labels := map[string]string{"service": test.service, "outcome": test.outcome, "code": codeLabel(test.status)}
			counted := r.sample("darban_requests_total", labels)
			timed := r.sample("darban_request_duration_seconds", map[string]string{"service": test.service, "outcome": test.outcome})
			status, line := r.do(test.method, test.host, test.target+"?token=hunter2", test.headers)
			if status != test.status {
				t.Fatalf("status %d, want %d", status, test.status)
			}
			if got := r.sample("darban_requests_total", labels); got != counted+1 {
				t.Errorf("darban_requests_total%v went %v to %v", labels, counted, got)
			}
			if got := r.sample("darban_request_duration_seconds", map[string]string{"service": test.service, "outcome": test.outcome}); got != timed+1 {
				t.Errorf("darban_request_duration_seconds count went %v to %v", timed, got)
			}
			if line["msg"] != "request" || line["method"] != test.method || line["host"] != test.host ||
				line["service"] != test.service || line["outcome"] != test.outcome || line["status"] != float64(test.status) {
				t.Errorf("log line %v", line)
			}
			if test.route != "" && (line["route"] != test.route || line["path"] != nil) ||
				test.route == "" && (line["route"] != nil || line["path"] != test.path) {
				t.Errorf("route %v, path %v; want route %q, path %q", line["route"], line["path"], test.route, test.path)
			}
			if line["client_ip"] != "192.0.2.10" {
				t.Errorf("client_ip %v", line["client_ip"])
			}
			if _, ok := line["duration_ms"].(float64); !ok {
				t.Errorf("duration_ms %v", line["duration_ms"])
			}
			if _, ok := line["bytes"].(float64); !ok {
				t.Errorf("bytes %v", line["bytes"])
			}
		})
	}
	if strings.Contains(r.logs.String(), "hunter2") || strings.Contains(r.logs.String(), "token") {
		t.Errorf("the query string reached the log:\n%s", r.logs.String())
	}
}

func TestNoSnapshotIsUnavailable(t *testing.T) {
	r := newObsRig(t)
	req := httptest.NewRequest("GET", "/shop/items/7", nil)
	req.Host = "api.example.net"
	res := httptest.NewRecorder()
	r.h.g.handle(nil, res, req)
	if res.Code != 503 {
		t.Fatalf("status %d", res.Code)
	}
	if got := r.sample("darban_requests_total", map[string]string{"service": "none", "outcome": "unavailable", "code": "503"}); got != 1 {
		t.Errorf("counter %v", got)
	}
	if lines := logLines(t, r.logs); len(lines) != 1 || lines[0]["outcome"] != "unavailable" {
		t.Errorf("log %v", lines)
	}
}

func TestAuthorizerDurationsByResult(t *testing.T) {
	r := newObsRig(t)
	for header, result := range map[string]string{"ok": "allowed", "deny": "denied", "forbid": "denied", "throttle": "throttled", "boom": "error"} {
		before := r.sample("darban_authz_duration_seconds", map[string]string{"result": result})
		r.do("GET", "api.example.net", "/shop/tabs/1/receipt", bearer(header))
		if got := r.sample("darban_authz_duration_seconds", map[string]string{"result": result}); got != before+1 {
			t.Errorf("%s: result %q observations went %v to %v", header, result, before, got)
		}
	}
	// A request that never reaches the authorizer is not observed.
	before := r.sample("darban_authz_duration_seconds", nil)
	r.do("GET", "api.example.net", "/shop/tabs/1/receipt", nil)
	if got := r.sample("darban_authz_duration_seconds", nil); got != before {
		t.Errorf("a missing Authorization was observed: %v to %v", before, got)
	}
}

func TestAliasRequestsAreCountedForPrometheusAndJSON(t *testing.T) {
	r := newObsRig(t)
	for range 3 {
		r.do("GET", "api.example.net", "/shop/legacy/42", bearer("ok"))
	}
	r.do("GET", "api.example.net", "/shop/old/items/7", nil)
	hits := r.h.g.aliasHits.list(r.h.active.Load())
	seen := 0
	for _, alias := range hits {
		got := r.sample("darban_alias_requests_total", map[string]string{"service": alias.Service, "method": alias.Method, "path": alias.Path})
		if got != float64(alias.Hits) {
			t.Errorf("%s %s %s: prometheus %v, JSON %d", alias.Service, alias.Method, alias.Path, got, alias.Hits)
		}
		seen += int(alias.Hits)
	}
	if seen != 4 {
		t.Errorf("JSON aliases counted %d hits, want 4", seen)
	}
}

func TestIdentityComesFromTheAuthorizerNotTheCaller(t *testing.T) {
	r := newObsRig(t)
	forged := http.Header{"Authorization": {"Bearer ok"}, "X-Id": {"forged"}, "X-Tid": {"forged"}, "User-Agent": {"agent/1"},
		"X-Zs-Masq-Aid": {"masq-1", "masq-2"}}
	_, line := r.do("GET", "api.example.net", "/shop/tabs/1/receipt", forged)
	identity, _ := line["identity"].(map[string]any)
	if identity["X-Id"] != "verified" || identity["X-Tid"] != "t-9" {
		t.Errorf("identity %v", line["identity"])
	}
	headers, _ := line["request_headers"].(map[string]any)
	if headers["User-Agent"] != "agent/1" || headers["X-Zs-Masq-Aid"] != "masq-1" || len(headers) != 2 {
		t.Errorf("request_headers %v", line["request_headers"])
	}
	// The authorizer answered without X-Tid: the caller's copy is not
	// logged in its place.
	_, line = r.do("GET", "api.example.net", "/shop/tabs/1/receipt", http.Header{"Authorization": {"Bearer partial"}, "X-Tid": {"forged"}})
	identity, _ = line["identity"].(map[string]any)
	if identity["X-Id"] != "verified" || identity["X-Tid"] != nil {
		t.Errorf("identity %v", line["identity"])
	}
	// A request the gateway did not authorize has no identity, whatever the
	// caller sent.
	_, line = r.do("GET", "api.example.net", "/shop/items/7", http.Header{"X-Id": {"forged"}, "Authorization": {"Bearer ok"}})
	if _, ok := line["identity"]; ok {
		t.Errorf("anonymous request logged identity %v", line["identity"])
	}
	// A refused request has none either.
	_, line = r.do("GET", "api.example.net", "/shop/tabs/1/receipt", http.Header{"Authorization": {"Bearer deny"}, "X-Id": {"forged"}})
	if _, ok := line["identity"]; ok {
		t.Errorf("refused request logged identity %v", line["identity"])
	}
	if strings.Contains(r.logs.String(), "forged") {
		t.Errorf("a caller's identity header was logged:\n%s", r.logs.String())
	}
}

func TestAccessLogLeavesOutCredentialsAndTruncates(t *testing.T) {
	r := newObsRig(t)
	long := strings.Repeat("é", 200)
	_, line := r.do("GET", "api.example.net", "/shop/"+strings.Repeat("a", 300)+"?q=secret", http.Header{
		"Authorization": {"Bearer ok"}, "Cookie": {"session=cookie-secret"}, "User-Agent": {long}})
	path, _ := line["path"].(string)
	if len(path) == 0 || len(path) > 256 {
		t.Errorf("path is %d bytes", len(path))
	}
	agent, _ := line["request_headers"].(map[string]any)["User-Agent"].(string)
	if len(agent) == 0 || len(agent) > 256 || strings.ContainsRune(agent, '\ufffd') {
		t.Errorf("User-Agent is %d bytes: %q", len(agent), agent)
	}
	for _, secret := range []string{"secret", "Bearer", "Cookie", "cookie-secret"} {
		if strings.Contains(r.logs.String(), secret) {
			t.Errorf("the log has %q:\n%s", secret, r.logs.String())
		}
	}
}

func TestAccessLogSettingsAreValidated(t *testing.T) {
	parse := func(accessLog string) (upstreamBindings, error) {
		raw := `{"hostname": "api.example.net", "authz": "http://127.0.0.1:9", "authorization": {"path": "/authz", "responseHeaders": ["X-Id"]}` +
			accessLog + `}`
		return parseBindings([]byte(raw), "bindings.json", true, false)
	}
	bindings, err := parse("")
	if err != nil || !bindings.AccessLog.enabled() {
		t.Fatalf("no accessLog: enabled=%v, %v", bindings.AccessLog.enabled(), err)
	}
	if bindings, err = parse(`, "accessLog": {"enabled": false}`); err != nil || bindings.AccessLog.enabled() {
		t.Fatalf("enabled false: enabled=%v, %v", bindings.AccessLog.enabled(), err)
	}
	bindings, err = parse(`, "accessLog": {"requestHeaders": ["user-agent", "x-zs-masq-aid", "User-Agent"], "identityHeaders": ["x-id"]}`)
	if err != nil || !bindings.AccessLog.enabled() || !slices.Equal(bindings.AccessLog.RequestHeaders, []string{"User-Agent", "X-Zs-Masq-Aid"}) ||
		!slices.Equal(bindings.AccessLog.IdentityHeaders, []string{"X-Id"}) {
		t.Fatalf("valid settings: %+v, %v", bindings.AccessLog, err)
	}
	for name, accessLog := range map[string]string{
		"Authorization":         `{"requestHeaders": ["authorization"]}`,
		"Cookie":                `{"requestHeaders": ["Cookie"]}`,
		"Proxy-Authorization":   `{"requestHeaders": ["Proxy-Authorization"]}`,
		"Set-Cookie":            `{"requestHeaders": ["Set-Cookie"]}`,
		"invalid request name":  `{"requestHeaders": ["Bad Header"]}`,
		"empty request name":    `{"requestHeaders": [""]}`,
		"invalid identity name": `{"identityHeaders": ["Bad Header"]}`,
		"unprojected identity":  `{"identityHeaders": ["X-Other"]}`,
		"unknown field":         `{"headers": ["X-Id"]}`,
		"enabled not a boolean": `{"enabled": "yes"}`,
	} {
		if _, err := parse(`, "accessLog": ` + accessLog); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// identityHeaders need an authorizer's responseHeaders at all.
	raw := `{"hostname": "api.example.net", "accessLog": {"identityHeaders": ["X-Id"]}}`
	if _, err := parseBindings([]byte(raw), "bindings.json", true, false); err == nil {
		t.Error("identityHeaders without authorization.responseHeaders accepted")
	}
}

func TestAccessLogSettingsReloadInPlace(t *testing.T) {
	r := newObsRig(t)
	r.do("GET", "api.example.net", "/shop/items/7", nil)
	off := false
	next := r.h.g.bindings
	next.AccessLog = accessLogConfig{Enabled: &off}
	if _, err := r.h.rec.reloadBindings(next, "next", time.Now()); err != nil {
		t.Fatal(err)
	}
	active := r.h.active.Load()
	res := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/shop/items/7", nil)
	req.Host = "api.example.net"
	active.gateway.handle(active, res, req)
	if res.Code != http.StatusTeapot || len(logLines(t, r.logs)) != 1 {
		t.Errorf("status %d, %d log lines; want 418 and the one from before the reload", res.Code, len(logLines(t, r.logs)))
	}
	// The counters survive the reload.
	if got := r.sample("darban_requests_total", map[string]string{"service": "shop", "outcome": "upstream"}); got != 2 {
		t.Errorf("requests counted %v, want 2", got)
	}
}

// serve starts the gateway's handler on a real listener, so streams and
// upgrades go over a connection.
func (r *obsRig) serve() *httptest.Server {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		active := r.h.active.Load()
		active.gateway.handle(active, w, q)
	}))
	r.t.Cleanup(server.Close)
	return server
}

func (r *obsRig) waitFor(what string, predicate func() bool) {
	r.t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if predicate() {
			return
		}
	}
	r.t.Fatalf("timed out waiting for %s", what)
}

func TestStreamedResponsesCountInFlightUntilTheyCloseAndTimeToStatus(t *testing.T) {
	r := newObsRig(t)
	server := r.serve()
	req, _ := http.NewRequest("GET", server.URL+"/stream/events", nil)
	req.Host = "api.example.net"
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	reader := bufio.NewReader(res.Body)
	if line, _ := reader.ReadString('\n'); line != "data: one\n" {
		t.Fatalf("first event %q: the stream was not flushed through the wrapper", line)
	}
	service := map[string]string{"service": "stream"}
	r.waitFor("the stream to count as in flight", func() bool { return r.sample("darban_requests_in_flight", service) == 1 })
	if got := r.sample("darban_requests_total", service); got != 0 {
		t.Errorf("an open stream counted as finished: %v", got)
	}
	time.Sleep(300 * time.Millisecond)
	close(r.release)
	body, _ := io.ReadAll(reader)
	if !strings.Contains(string(body), "data: two") {
		t.Errorf("rest of the stream %q", body)
	}
	r.waitFor("the stream to finish", func() bool { return r.sample("darban_requests_total", service) == 1 })
	if got := r.sample("darban_requests_in_flight", service); got != 0 {
		t.Errorf("in flight %v after the stream closed", got)
	}
	if got := r.sample("darban_requests_in_flight", nil); got != 0 {
		t.Errorf("in flight %v after the stream closed", got)
	}
	// The duration is the time to the status, not to the end of the body.
	if sum := r.histogramSum("darban_request_duration_seconds", service); sum > 0.25 {
		t.Errorf("duration histogram holds %vs for a stream that was open 0.3s after its status", sum)
	}
	lines := logLines(t, r.logs)
	if len(lines) != 1 || lines[0]["status"] != float64(200) || lines[0]["outcome"] != "upstream" {
		t.Fatalf("log %v", lines)
	}
	if took, _ := lines[0]["duration_ms"].(float64); took < 300 {
		t.Errorf("duration_ms %v: the log must cover the whole stream", took)
	}
	if bytes, _ := lines[0]["bytes"].(float64); bytes != float64(len("data: one\n\ndata: two\n\n")) {
		t.Errorf("bytes %v", lines[0]["bytes"])
	}
}

func TestUpgradedConnectionsWorkThroughTheWrapper(t *testing.T) {
	r := newObsRig(t)
	server := r.serve()
	conn, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(conn, "GET /stream/ws HTTP/1.1\r\nHost: api.example.net\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	reader := bufio.NewReader(conn)
	res, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d, want 101", res.StatusCode)
	}
	io.WriteString(conn, "ping")
	echo := make([]byte, 4)
	if _, err := io.ReadFull(reader, echo); err != nil || string(echo) != "ping" {
		t.Fatalf("echo %q, %v", echo, err)
	}
	service := map[string]string{"service": "stream"}
	if got := r.sample("darban_requests_in_flight", service); got != 1 {
		t.Errorf("an open WebSocket counts %v in flight, want 1", got)
	}
	conn.Close()
	r.waitFor("the WebSocket to finish", func() bool {
		return r.sample("darban_requests_total", map[string]string{"service": "stream", "outcome": "upstream", "code": "101"}) == 1
	})
	if got := r.sample("darban_requests_in_flight", nil); got != 0 {
		t.Errorf("in flight %v after the WebSocket closed", got)
	}
	if lines := logLines(t, r.logs); len(lines) != 1 || lines[0]["status"] != float64(101) {
		t.Errorf("log %v", lines)
	}
}

func TestWrapperKeepsTheWriterInterfaces(t *testing.T) {
	var w http.ResponseWriter = &requestObservation{}
	if _, ok := w.(http.Flusher); !ok {
		t.Error("not an http.Flusher")
	}
	if _, ok := w.(http.Hijacker); !ok {
		t.Error("not an http.Hijacker")
	}
	if _, ok := w.(io.ReaderFrom); !ok {
		t.Error("not an io.ReaderFrom")
	}
	// io.Copy takes the underlying writer's ReadFrom through the wrapper, and
	// the bytes are counted.
	counted := make(chan int64, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		o := &requestObservation{ResponseWriter: w}
		n, err := io.Copy(o, strings.NewReader(strings.Repeat("x", 100000)))
		if err != nil || n != 100000 {
			t.Errorf("copied %d, %v", n, err)
		}
		counted <- o.bytes
	}))
	defer server.Close()
	res, err := http.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if body, _ := io.ReadAll(res.Body); len(body) != 100000 {
		t.Errorf("client got %d bytes", len(body))
	}
	if got := <-counted; got != 100000 {
		t.Errorf("counted %d bytes", got)
	}
}

func TestMetricsEndpointsServePrometheusAndJSON(t *testing.T) {
	r := newObsRig(t)
	r.do("GET", "api.example.net", "/shop/items/7", nil)
	res := httptest.NewRecorder()
	r.h.g.obs.handler().ServeHTTP(res, httptest.NewRequest("GET", "/metrics", nil))
	body := res.Body.String()
	for _, want := range []string{
		`darban_requests_total{code="418",outcome="upstream",service="shop"} 1`,
		`darban_requests_in_flight{service="none"} 0`,
		`darban_request_duration_seconds_bucket{outcome="upstream",service="shop",le="0.005"}`,
		`darban_request_duration_seconds_bucket{outcome="upstream",service="shop",le="30"}`,
		"go_goroutines", "process_cpu_seconds_total",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %s", want)
		}
	}
	// The JSON document keeps its shape.
	var requests atomic.Uint64
	requests.Store(5)
	res = httptest.NewRecorder()
	r.h.g.metricsJSON(&r.h.active, &requests).ServeHTTP(res, httptest.NewRequest("GET", "/metrics.json", nil))
	var document struct {
		Requests  uint64
		CPUMicros *int64
		Aliases   []aliasMetric
	}
	if err := json.Unmarshal(res.Body.Bytes(), &document); err != nil || document.Requests != 5 || document.CPUMicros == nil ||
		len(document.Aliases) == 0 || res.Header().Get("Content-Type") != "application/json" {
		t.Errorf("/metrics.json %q, %v", res.Body.String(), err)
	}
}
