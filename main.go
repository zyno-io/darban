package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
)

type operationKey struct {
	method, path string
}

type registeredRoute struct {
	key operationKey
	// encodedSlash names the path parameters that accept an encoded /
	// (x-darban-allow-encoded-slash). Only an operation's own route has any.
	encodedSlash map[string]bool
	// service is the service whose upstream serves the route: the owner, or
	// a rewrite's target. path is the upstream path template.
	service string
	path    string
	// protected reports that the gateway authorizes the operation.
	protected bool
	// alias is set for an alias of an operation.
	alias *routeAlias
}

var (
	literalPath = regexp.MustCompile(`^(/([a-z0-9-]+|\.well-known))+$`)
	serviceDNS  = regexp.MustCompile(`^[a-z0-9-]+\.[a-z0-9-]+\.svc\.cluster\.local$`)
	dnsName     = regexp.MustCompile("^[a-z0-9-]+([.][a-z0-9-]+)+$")
)

// readJSON decodes one JSON value strictly: unknown fields at any depth and
// trailing data are errors.
func readJSON(path string, value any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return decodeJSON(raw, path, value)
}

// decodeJSON decodes one JSON value strictly: no unknown fields and nothing
// after the value.
func decodeJSON(raw []byte, path string, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("%s: unexpected data after the JSON value", path)
	}
	return nil
}

func upstreamOrigin(address string, local bool) (*url.URL, error) {
	target, err := url.Parse(address)
	if err != nil {
		return nil, err
	}
	host := target.Hostname()
	clusterHost := serviceDNS.MatchString(host)
	localHost := local && (host == "localhost" || net.ParseIP(host).IsLoopback())
	if (target.Scheme != "http" && target.Scheme != "https") || (!clusterHost && !localHost) || target.Port() == "" ||
		target.Path != "" || target.RawQuery != "" || target.User != nil || target.Fragment != "" {
		return nil, errors.New("expected a private Kubernetes Service origin or local loopback")
	}
	return target, nil
}

// dialVerified dials a TLS upstream when the config does its own verification.
// The TLS state carries no server name for an IP literal (no SNI is sent), so
// the dialed host is supplied to the verifier explicitly.
func dialVerified(transport *http.Transport, base *tls.Config) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		conn, err := transport.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		config := base.Clone()
		config.ServerName = host
		config.VerifyConnection = func(state tls.ConnectionState) error {
			state.ServerName = host
			return base.VerifyConnection(state)
		}
		client := tls.Client(conn, config)
		// DialTLSContext bypasses TLSHandshakeTimeout, so bound it here.
		if timeout := transport.TLSHandshakeTimeout; timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, timeout)
			defer cancel()
		}
		if err := client.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, err
		}
		return client, nil
	}
}

func newTransport(tlsConfig *tls.Config) *http.Transport {
	transport := newBaseTransport(tlsConfig)
	if tlsConfig != nil && tlsConfig.VerifyConnection != nil {
		transport.DialTLSContext = dialVerified(transport, tlsConfig)
	}
	return transport
}

func newBaseTransport(tlsConfig *tls.Config) *http.Transport {
	return &http.Transport{
		TLSClientConfig:     tlsConfig,
		TLSHandshakeTimeout: 2 * time.Second,
		DialContext: (&net.Dialer{
			Timeout:   2 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:        192,
		MaxIdleConnsPerHost: 64,
		// No cap on connections per backend: SSE streams, WebSockets and long
		// downloads each hold one for as long as they stay open, and a cap would
		// make every other request to that backend wait behind them.
		MaxConnsPerHost:       0,
		IdleConnTimeout:       10 * time.Second,
		ResponseHeaderTimeout: 2 * time.Second,
		DisableCompression:    true,
	}
}

func writeStatus(w http.ResponseWriter, status int) {
	w.WriteHeader(status)
}

type snapshot struct {
	contractServices []string
	// services holds the effective binding of each served contract service,
	// and proxies how its requests go upstream.
	services map[string]serviceBinding
	proxies  map[string]*serviceProxy
	// owners maps each served prefix to its service, and alternateHosts each
	// alternate host to its service's prefix.
	owners         map[string]string
	alternateHosts map[string]string
	// root is the service with the prefix /.
	root string

	// unserved holds the prefixes of bound services with no accepted
	// contract, which fail closed.
	unserved map[string]bool
	// routes, extras, denied and passthrough are keyed by public path
	// template. table matches requests against them; it is built on first use.
	denied      map[operationKey]bool
	passthrough map[operationKey]bool
	routes      map[operationKey]registeredRoute
	extras      map[operationKey]registeredRoute
	table       routeTable
	tableOnce   sync.Once
	revision    string
	specYAML    []byte
	specJSON    []byte
	// specs holds the documents as served, compressed on first use.
	specsOnce [2]sync.Once
	specs     [2]specDocument
	// gateway serves the snapshot with the bindings it was built from.
	gateway *gateway
}

func (s *snapshot) routeTable() routeTable {
	s.tableOnce.Do(func() { s.table = newRouteTable(s.routes, s.extras, s.denied, s.passthrough) })
	return s.table
}

func (s *snapshot) match(method, raw, decoded, hostPrefix string) routeMatch {
	return s.routeTable().matchRequest(method, raw, decoded, hostPrefix)
}

type routeParamsKey struct{}

// gateway serves one bindings revision. A bindings reload makes a new
// gateway that shares the transports, the authorizer client, the upstream
// verifier, the EndpointSlice catalog and the status stores.
type gateway struct {
	authzRouteToken string
	contractStatus  *contractStatusStore
	bindingsStatus  *bindingsStatusStore
	bindings        upstreamBindings
	// bindingsRevision is the SHA-256 of the bindings file, loaded at
	// bindingsLoadedAt.
	bindingsRevision string
	bindingsLoadedAt time.Time
	transports       *transports
	authClient       *http.Client
	upstreamTLS      *upstreamVerifier
	endpoints        endpointCatalog
	// aliasHits counts the requests each alias routed, across snapshots.
	aliasHits *aliasCounters
	// obs records the metrics and the access log of every gateway.
	obs *observer
}

func newGateway(bindings upstreamBindings) *gateway {
	verifier, err := newUpstreamVerifier(bindings.UpstreamTLS)
	if err != nil {
		// loadBindings already validated the options.
		log.Fatal(err)
	}
	tlsConfig := verifier.tlsConfig()
	return &gateway{
		contractStatus:  new(contractStatusStore),
		bindingsStatus:  new(bindingsStatusStore),
		aliasHits:       new(aliasCounters),
		obs:             newObserver(os.Stdout),
		upstreamTLS:     verifier,
		authzRouteToken: os.Getenv("DARBAN_AUTHZ_ROUTE_TOKEN"),
		bindings:        bindings,
		transports:      &transports{base: newTransport(tlsConfig)},
		authClient: &http.Client{
			Transport:     newTransport(tlsConfig),
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// withBindings returns a gateway for new bindings that shares everything
// else with g.
func (g *gateway) withBindings(bindings upstreamBindings, revision string, loadedAt time.Time) *gateway {
	next := *g
	next.bindings, next.bindingsRevision, next.bindingsLoadedAt = bindings, revision, loadedAt
	return &next
}

func (g *gateway) build(compiled candidate) *snapshot {
	active := &snapshot{
		gateway:          g,
		contractServices: compiled.contractServices,
		services:         compiled.services,
		proxies:          make(map[string]*serviceProxy, len(compiled.services)),
		owners:           maps.Clone(compiled.owners),
		root:             compiled.root,
		unserved:         make(map[string]bool, len(compiled.unserved)),
		denied:           make(map[operationKey]bool, len(compiled.denied)),
		passthrough:      make(map[operationKey]bool, len(compiled.passthrough)),
		routes:           make(map[operationKey]registeredRoute, len(compiled.routes)),
		extras:           make(map[operationKey]registeredRoute, len(compiled.extras)),
		revision:         compiled.revision,
		specYAML:         compiled.specYAML,
		specJSON:         compiled.specJSON,
	}
	// An alternate host follows its service's prefix, which a contract can set,
	// and fails closed with it while the service has no accepted contract.
	active.alternateHosts = make(map[string]string)
	for name, binding := range g.bindings.Services {
		prefix := binding.Prefix
		if prefix == "" {
			prefix = "/" + name
		}
		for _, host := range binding.AlternateHosts {
			active.alternateHosts[host] = prefix
		}
	}
	if active.owners == nil {
		active.owners = make(map[string]string, len(compiled.services))
	}
	for name, binding := range compiled.services {
		if binding.root() {
			for _, segment := range slices.Sorted(maps.Keys(active.owners)) {
				if active.owners[segment] == name {
					binding.segments = append(binding.segments, segment)
				}
			}
		}
		active.proxies[name] = g.newServiceProxy(binding)
		if !binding.root() {
			active.owners[binding.Prefix] = name
		}
		for _, host := range binding.AlternateHosts {
			active.alternateHosts[host] = binding.Prefix
		}
	}
	for _, prefix := range compiled.unserved {
		active.unserved[prefix] = true
	}
	for _, key := range compiled.denied {
		active.denied[key] = true
	}
	for _, key := range compiled.passthrough {
		active.passthrough[key] = true
	}
	register := func(route compiledOperation) registeredRoute {
		registered := registeredRoute{key: route.key, service: route.service, path: route.path, protected: route.protected, alias: route.alias}
		if route.alias == nil && len(route.encodedSlash) > 0 {
			registered.encodedSlash = make(map[string]bool, len(route.encodedSlash))
			for _, name := range route.encodedSlash {
				registered.encodedSlash[name] = true
			}
		}
		return registered
	}
	for _, route := range compiled.routes {
		active.routes[route.key] = register(route)
	}
	for _, extra := range compiled.extras {
		active.extras[extra.key] = register(extra)
	}
	active.routeTable()
	return active
}

// serve verifies a request before it routes it. It must match a contract
// operation or an extra route of the service its prefix (or alternate host)
// names, by method and path, or it gets 404. A bound service without an
// accepted contract gets 503.
func (g *gateway) serve(active *snapshot, w http.ResponseWriter, r *http.Request) {
	path, _, _ := strings.Cut(r.RequestURI, "?")
	state := observationOf(r)
	// ReverseProxy cannot forward an Upgrade value with a byte outside
	// printable ASCII and answers 502 without contacting the backend, which
	// would read as an upstream failure. It is the caller's malformed request.
	for _, value := range r.Header.Values("Upgrade") {
		if strings.ContainsFunc(value, func(c rune) bool { return c < 0x20 || c > 0x7e }) {
			reject(w, r, http.StatusBadRequest, outcomeOther)
			return
		}
	}
	if active == nil {
		reject(w, r, http.StatusServiceUnavailable, outcomeUnavailable)
		return
	}
	hostPrefix := ""
	if r.Host != g.bindings.Hostname {
		if hostPrefix = active.alternateHosts[r.Host]; hostPrefix == "" {
			reject(w, r, http.StatusNotFound, outcomeNoRoute)
			return
		}
	}
	if hostPrefix == "" && path != "" && (path == g.bindings.OpenAPI.YAMLPath || path == g.bindings.OpenAPI.JSONPath) {
		state.setOutcome(outcomeSpec)
		g.serveSpec(active, w, r, path == g.bindings.OpenAPI.JSONPath)
		return
	}
	method := r.Method
	requested := r.Header.Get("Access-Control-Request-Method")
	preflight := len(g.bindings.BrowserOrigins) > 0 && r.Method == http.MethodOptions && requested != ""
	if preflight {
		method = requested
	}
	// A real preflight asks about another method. On a backendCORS service the
	// backend answers it, without authorization, since it carries no
	// credentials.
	corsPreflight := r.Method == http.MethodOptions && requested != "" && requested != http.MethodOptions
	prefix := routePrefix(path)
	// matchPrefix is what the matcher puts before an alternate host's path.
	matchPrefix := hostPrefix
	switch {
	case hostPrefix == rootPrefix:
		// A root service's alternate host serves the root service's own first
		// segments. The host names the service, so the first segment is
		// matched decoded, as it was below a prefix.
		matchPrefix = ""
		if prefix = routePrefix(r.URL.Path); !pathSegment.MatchString(strings.TrimPrefix(prefix, "/")) {
			reject(w, r, http.StatusNotFound, outcomeNoRoute)
			return
		}
		if active.root == "" {
			reject(w, r, http.StatusServiceUnavailable, outcomeUnavailable)
			return
		}
		if active.owners[prefix] != active.root {
			reject(w, r, http.StatusNotFound, outcomeNoRoute)
			return
		}
	case hostPrefix != "":
		prefix = hostPrefix
	case routePrefix(r.URL.Path) != prefix:
		// The matcher decodes the path, so an encoded prefix such as
		// /sh%6Fp/x would otherwise reach a service under /shop.
		reject(w, r, http.StatusNotFound, outcomeNoRoute)
		return
	}
	// A prefix no service owns names none.
	state.setService(active.owners[prefix])
	// Backends resolve dot segments, empty segments and encoded separators
	// their own way, so only a path with one meaning is matched.
	// A path with an encoded / is accepted only by the matcher, for a routed
	// operation whose parameter allows it. Until then it is refused as it
	// always was: here when the service has no contract, and below when no
	// operation takes it.
	if encoded := hasEncodedSlash(path); encoded && active.unserved[prefix] || !encoded && !canonicalPath(path, r.URL.Path) {
		reject(w, r, http.StatusNotFound, outcomeNoRoute)
		return
	}
	if active.unserved[prefix] {
		state.setService(g.serviceForPrefix(prefix))
		reject(w, r, http.StatusServiceUnavailable, outcomeUnavailable)
		return
	}
	owner := active.services[active.owners[prefix]]
	match := active.match(method, path, r.URL.Path, matchPrefix)
	backendPreflight := false
	if corsPreflight {
		// On a backendCORS owner an OPTIONS operation is served as itself,
		// with its own policy. Any other preflight goes to the backend for a
		// path it serves, when the service that serves the path, which a
		// rewrite can make another one, is backendCORS too. An alias's OPTIONS
		// operation preflights like its target's, by the target's CORS mode.
		options := active.match(http.MethodOptions, path, r.URL.Path, matchPrefix)
		if options.route != nil && options.route.alias != nil && options.route.alias.derived {
			// A derived OPTIONS alias stands only for the aliases it follows. A
			// preflight for another method on the path is decided by that
			// method's route, as if the derived alias did not exist.
			target := active.match(requested, path, r.URL.Path, matchPrefix)
			if target.route == nil || target.route.alias == nil || target.route.service != options.route.service ||
				target.route.alias.successor != options.route.alias.successor {
				if method == http.MethodOptions {
					match = routeMatch{}
				}
				options = routeMatch{}
			}
		}
		if options.route != nil && options.route.alias != nil {
			owner = active.services[options.route.service]
		}
		if owner.BackendCORS && (options.route != nil || options.denied || options.invalid || options.passthrough) {
			match, method = options, http.MethodOptions
		} else if target := active.match(requested, path, r.URL.Path, matchPrefix); target.route != nil &&
			!target.denied && !target.invalid && active.services[target.route.service].BackendCORS {
			match, method, backendPreflight = target, requested, true
		}
	}
	// Internal operations, and operations the service's selection leaves out,
	// are refused like any path no operation declares.
	if match.denied || match.invalid || match.route == nil {
		reject(w, r, http.StatusNotFound, outcomeNoRoute)
		return
	}
	registered := *match.route
	state.setRoute(registered.key.path)
	if registered.alias != nil {
		// A parameter can hold a value the target's routes treat differently,
		// such as a literal sibling or an internal path, so the alias serves
		// only what its successor path reaches as itself.
		if !active.aliasReaches(registered.alias, match.params) {
			reject(w, r, http.StatusNotFound, outcomeNoRoute)
			return
		}
		g.announceAlias(w, registered.alias, match.params, hostPrefix != "")
	}
	// A cookie without a path for a request to a root service's segment is
	// scoped to that segment, whichever service serves the path.
	rootSegment := ""
	if hostPrefix == "" && active.root != "" && active.owners[prefix] == active.root {
		rootSegment = prefix
	}
	proxy := active.proxies[registered.service]
	upstreamMethod := ""
	if r.Method == http.MethodHead && registered.key.method == http.MethodGet {
		// Backends need not route HEAD, so send GET. The server drops the body
		// for the HEAD caller.
		upstreamMethod = http.MethodGet
	}
	target := upstreamPath(registered.path, match.params)
	rawTarget := upstreamRawPath(registered.path, match.params, registered.encodedSlash)
	// The matcher allows one trailing slash, and the backend still sees it, as
	// it did on the direct routes. With an encoded-slash parameter the raw
	// forms decide: a decoded value can end in a / of its own.
	if rawTarget != "" {
		if strings.HasSuffix(path, "/") && !strings.HasSuffix(rawTarget, "/") {
			target, rawTarget = target+"/", rawTarget+"/"
		}
		// Fail closed: Go sends RawPath only while it is a valid encoding of
		// Path, and otherwise re-escapes Path, which would send a flagged /
		// literally.
		if (&url.URL{Path: target, RawPath: rawTarget}).EscapedPath() != rawTarget {
			reject(w, r, http.StatusNotFound, outcomeNoRoute)
			return
		}
	} else if strings.HasSuffix(r.URL.Path, "/") && !strings.HasSuffix(target, "/") {
		target += "/"
	}
	// Anonymous operations and backendAuth services leave authorization to
	// the backend, with the caller's Authorization.
	backendAuthorization := !registered.protected || proxy.binding.BackendAuth || backendPreflight
	g.serveService(w, r, proxy, target, rawTarget, backendAuthorization, preflight, method, upstreamMethod, rootSegment, registered)
}

// serviceForPrefix returns the bound service with a prefix, for a prefix that
// serves no contract, which the snapshot does not map to its service.
func (g *gateway) serviceForPrefix(prefix string) string {
	for name, binding := range g.bindings.Services {
		if binding.Prefix == prefix || binding.Prefix == "" && "/"+name == prefix {
			return name
		}
	}
	return ""
}

// adminMux is the admin port: status, the probes, the drain hook and the JSON
// metrics document. The Prometheus metrics are on their own listener, so a
// scraper never needs to reach this one.
func (g *gateway) adminMux(active *atomic.Pointer[snapshot], draining, ready *atomic.Bool, requests *atomic.Uint64) *http.ServeMux {
	g.obs.registerStatus(g, active, draining)
	probes := http.NewServeMux()
	probes.HandleFunc("GET /status", g.statusHandler(active, draining))
	probes.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	probes.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		snapshot := active.Load()
		if snapshot == nil || draining.Load() || !ready.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, snapshot.revision)
	})
	probes.HandleFunc("GET /drain", func(w http.ResponseWriter, _ *http.Request) {
		draining.Store(true)
		log.Print("gateway draining")
		time.Sleep(3 * time.Second)
		w.WriteHeader(http.StatusOK)
	})
	probes.HandleFunc("GET /metrics", g.metricsJSON(active, requests))
	return probes
}

// metricsJSON serves the JSON metrics document: the request count, the CPU
// time and the alias hits. It is the admin port's GET /metrics, as it was
// before the Prometheus endpoint, which has its own listener.
func (g *gateway) metricsJSON(active *atomic.Pointer[snapshot], requests *atomic.Uint64) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		var usage syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		cpu := int64(usage.Utime.Sec+usage.Stime.Sec)*1_000_000 + int64(usage.Utime.Usec) + int64(usage.Stime.Usec)
		body, err := json.Marshal(metrics{Requests: requests.Load(), CPUMicros: cpu, Aliases: g.aliasHits.list(active.Load())})
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(append(body, '\n'))
	}
}

func main() {
	manifest := flag.String("manifest", "", "local contract manifest YAML")
	namespace := flag.String("namespace", "", "namespace of GatewayContracts")
	contracts := flag.String("contracts", "", "GatewayContract list JSON, as kubectl get gatewaycontracts -o json prints it; one-shot only")
	printSpec := flag.Bool("print-spec", false, "compile the contracts once and print the public OpenAPI")
	printReport := flag.Bool("report", false, "compile the contracts once, print what the gateway does with each operation, and exit 1 on a rejection")
	bindingsPath := flag.String("bindings", "/config/bindings.json", "private service bindings")
	checkContract := flag.String("check-contract", "", "compile this OpenAPI YAML as -service's contract, as the live gateway would, and exit 1 with the reason when it fails; -contracts optionally lists the live contracts")
	checkService := flag.String("service", "", "the service -check-contract checks")
	checkRewrites := flag.String("rewrites", "", "with -check-contract: the service's spec.rewrites, as a YAML or JSON list")
	checkUpstream := flag.String("upstream", "", "with -check-contract: the service's spec.upstream")
	checkPrefix := flag.String("prefix", "", "with -check-contract: the service's spec.prefix")
	cert := flag.String("cert", "/tls/tls.crt", "gateway TLS certificate")
	key := flag.String("key", "/tls/tls.key", "gateway TLS key")
	metricsAddr := flag.String("metrics-addr", ":9090", "address of the Prometheus metrics listener, which serves GET /metrics and nothing else")
	flag.Parse()

	if *checkContract != "" || *checkService != "" || *checkRewrites != "" || *checkUpstream != "" || *checkPrefix != "" {
		switch {
		case *checkContract == "" || *checkService == "":
			log.Fatal("-check-contract and -service go together; -rewrites, -upstream and -prefix need them")
		case *manifest != "" || *namespace != "" || *printSpec || *printReport:
			log.Fatal("-check-contract takes only -service, -bindings, -contracts, -rewrites, -upstream and -prefix")
		}
		// The CA bundle is the gateway's to read; a check does not dial.
		bindings, _, err := readBindings(*bindingsPath, false, false)
		if err != nil {
			log.Fatal(err)
		}
		check := contractCheck{openAPIPath: *checkContract, service: *checkService, contractsPath: *contracts,
			rewritesPath: *checkRewrites, upstream: *checkUpstream, prefix: *checkPrefix}
		if err := check.run(os.Stdout, bindings); err != nil {
			fmt.Fprintf(os.Stderr, "contract %s rejected: %s\n", *checkService, oneLine(err.Error()))
			os.Exit(1)
		}
		return
	}

	sources := 0
	for _, source := range []string{*manifest, *namespace, *contracts} {
		if source != "" {
			sources++
		}
	}
	oneShot := *printSpec || *printReport
	switch {
	case sources != 1:
		log.Fatal("specify exactly one of -manifest, -namespace or -contracts")
	case *printSpec && *printReport:
		log.Fatal("specify at most one of -print-spec and -report")
	case oneShot && *namespace != "":
		log.Fatal("-print-spec and -report need -manifest or -contracts")
	case *contracts != "" && !oneShot:
		log.Fatal("-contracts needs -print-spec or -report")
	}
	bindings, bindingsRevision, err := readBindings(*bindingsPath, *manifest != "", true)
	if err != nil {
		log.Fatal(err)
	}
	if oneShot {
		var regs []registration
		if *contracts != "" {
			regs, err = loadContractList(*contracts)
		} else {
			regs, err = loadLocal(*manifest)
		}
		if err != nil {
			log.Fatal(err)
		}
		if *printReport {
			ok, err := writeReport(os.Stdout, regs, bindings)
			if err != nil {
				log.Fatal(err)
			}
			if !ok {
				os.Exit(1)
			}
			return
		}
		compiled, err := compileStrict(regs, bindings)
		if err != nil {
			log.Fatal(err)
		}
		if _, err := os.Stdout.Write(compiled.specYAML); err != nil {
			log.Fatal(err)
		}
		return
	}
	bindings.requireAuthz = true
	gateway := newGateway(bindings)
	gateway.bindingsRevision, gateway.bindingsLoadedAt = bindingsRevision, time.Now()
	gateway.bindingsStatus.current.Store(gateway)
	var active atomic.Pointer[snapshot]
	reload := &reconciler{gateway: gateway, active: &active, watched: *namespace}
	var current cache.SharedIndexInformer
	if *namespace != "" {
		config, err := rest.InClusterConfig()
		if err != nil {
			log.Fatal(err)
		}
		current, err = newGatewayContractInformer(config, *namespace, bindings.ContractAPIGroup)
		if err != nil {
			log.Fatal(err)
		}
		gateway.endpoints, err = newEndpointCatalog(config, bindings, *namespace)
		if err != nil {
			log.Fatal(err)
		}
	}
	certificate, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatal(err)
	}
	var currentCertificate atomic.Pointer[tls.Certificate]
	currentCertificate.Store(&certificate)
	traffic, err := net.Listen("tcp", ":8443")
	if err != nil {
		log.Fatal(err)
	}
	admin, err := net.Listen("tcp", ":8081")
	if err != nil {
		log.Fatal(err)
	}
	metricsListener, err := net.Listen("tcp", *metricsAddr)
	if err != nil {
		log.Fatal(err)
	}
	var draining atomic.Bool
	var requests atomic.Uint64

	probes := gateway.adminMux(&active, &draining, &reload.ready, &requests)

	apiServer := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			// Each snapshot carries the gateway for its bindings.
			snapshot := active.Load()
			if snapshot == nil {
				gateway.handle(nil, w, r)
				return
			}
			snapshot.gateway.handle(snapshot, w, r)
		}),
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				return currentCertificate.Load(), nil
			},
		},
		ReadHeaderTimeout: 2 * time.Second,
		IdleTimeout:       20 * time.Second,
	}
	adminServer := &http.Server{Handler: probes, ReadHeaderTimeout: 2 * time.Second}
	metricsServer := &http.Server{Handler: gateway.obs.metricsMux(), ReadHeaderTimeout: 2 * time.Second}
	stopping, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go refreshCertificate(stopping, *cert, *key, &currentCertificate)
	go gateway.upstreamTLS.run(stopping)
	gateway.endpoints.run(stopping)
	failures := make(chan error, 4)
	go func() { failures <- apiServer.ServeTLS(traffic, "", "") }()
	go func() { failures <- adminServer.Serve(admin) }()
	go func() { failures <- metricsServer.Serve(metricsListener) }()
	go reload.watchBindings(stopping, *bindingsPath, *manifest != "", bindingsRevision, bindingsPollInterval)
	if current == nil {
		go reload.watchLocal(stopping, *manifest)
	} else {
		go func() {
			if err := reload.watchCluster(stopping, current); err != nil {
				failures <- err
			}
		}()
	}

	select {
	case <-stopping.Done():
	case err := <-failures:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Printf("server stopped: %v", err)
		}
	}
	draining.Store(true)
	shutdown, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := apiServer.Shutdown(shutdown); err != nil {
		log.Printf("gateway drain ended: %v", err)
	}
	if err := adminServer.Shutdown(shutdown); err != nil {
		log.Printf("admin drain ended: %v", err)
	}
	if err := metricsServer.Shutdown(shutdown); err != nil {
		log.Printf("metrics drain ended: %v", err)
	}
	// After the servers drain, so the lines of the last requests are written.
	gateway.obs.close(2 * time.Second)
}
