package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// rootRig serves suite at the root, with the legacy prefix /suite and the
// legacy host suite.example.net, next to sales at /sales.
type rootRig struct {
	h          *skipHarness
	upstream   map[string]*http.Request
	authorizer *http.Request
}

const rootContract = `openapi: 3.1.0
paths:
  /crm/contacts:
    get:
      operationId: listContacts
      security: [{account: []}]
      responses: {'200': {description: OK}}
  /crm/contacts/{id}:
    get:
      operationId: getContact
      security: [{account: []}]
      x-darban-aliases: [{path: '/crm/people/{id}', deprecated: true}]
      responses: {'200': {description: OK}}
    options:
      operationId: contactOptions
      security: []
      x-darban-policy: anonymous
      responses: {'204': {description: OK}}
  /forms/{id}:
    get:
      operationId: getForm
      security: []
      x-darban-policy: anonymous
      responses: {'200': {description: OK}}
  /zrpc/run:
    post:
      x-darban-visibility: internal
components:
  securitySchemes:
    account: {type: http, scheme: bearer}
`

func rootBindings(origins []string, suite, sales serviceBinding) upstreamBindings {
	suite.Prefix, suite.LegacyPrefixes, suite.LegacyHosts = "/", []string{"/suite"}, []string{"suite.example.net"}
	sales.Prefix = "/sales"
	return upstreamBindings{
		Hostname: "api.example.net", BrowserOrigins: origins,
		Authorization: authorizationConfig{Path: "/authz", RequestHeaders: []string{"X-Tenant"}},
		OpenAPI:       openAPIConfig{YAMLPath: "/openapi.yaml"},
		Services:      map[string]serviceBinding{"suite": suite, "sales": sales},
	}
}

func newRootRig(t *testing.T, bindings upstreamBindings, regs ...registration) *rootRig {
	t.Helper()
	r := &rootRig{upstream: map[string]*http.Request{}}
	for _, name := range []string{"suite", "sales"} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			r.upstream[name] = q.Clone(q.Context())
			w.Header().Set("Set-Cookie", "session=1; Path=/crm")
			w.WriteHeader(http.StatusTeapot)
		}))
		t.Cleanup(server.Close)
		binding := bindings.Services[name]
		binding.Origin = server.URL
		bindings.Services[name] = binding
	}
	authz := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.authorizer = q.Clone(q.Context())
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(authz.Close)
	bindings.Authz = authz.URL
	if _, err := parseBindingsValue(bindings); err != nil {
		t.Fatal(err)
	}
	r.h = newSkipHarness(t, bindings)
	r.h.apply(regs...)
	return r
}

// parseBindingsValue runs the bindings checks of parseBindings on a value.
func parseBindingsValue(bindings upstreamBindings) (upstreamBindings, error) {
	raw, err := json.Marshal(bindings)
	if err != nil {
		return bindings, err
	}
	return parseBindings(raw, "bindings.json", true, false)
}

func rootRegs() []registration {
	return []registration{
		{serviceName: "suite", openAPI: rootContract, rewrites: "[]"},
		contractFor("sales", "/items", "salesItems"),
	}
}

func (r *rootRig) do(method, host, target string, headers http.Header) *httptest.ResponseRecorder {
	clear(r.upstream)
	r.authorizer = nil
	req := httptest.NewRequest(method, target, nil)
	req.Host = host
	req.Header.Set("Authorization", "Bearer caller")
	for name, values := range headers {
		req.Header[name] = values
	}
	res := httptest.NewRecorder()
	r.h.g.serve(r.h.active.Load(), res, req)
	return res
}

func (r *rootRig) sent() string {
	for name, req := range r.upstream {
		return name + " " + req.Method + " " + req.URL.RequestURI()
	}
	return ""
}

func TestRootServiceRoutesItsSegments(t *testing.T) {
	r := newRootRig(t, rootBindings(nil, serviceBinding{}, serviceBinding{}), rootRegs()...)
	if status := r.h.status()["suite"]; status.Rejected || !slices.Equal(status.Segments, []string{"/crm", "/forms", "/zrpc"}) ||
		!slices.Equal(status.LegacyPrefixes, []string{"/suite"}) {
		t.Fatalf("status %+v", status)
	}
	for _, test := range []struct {
		method, path string
		code         int
		sent         string
	}{
		{"GET", "/crm/contacts?q=1", http.StatusTeapot, "suite GET /crm/contacts?q=1"},
		{"GET", "/crm/contacts/7", http.StatusTeapot, "suite GET /crm/contacts/7"},
		{"GET", "/crm/people/7", http.StatusTeapot, "suite GET /crm/contacts/7"},
		{"GET", "/forms/f", http.StatusTeapot, "suite GET /forms/f"},
		{"GET", "/sales/items", http.StatusTeapot, "sales GET /items"},
		{"GET", "/crm/unknown", http.StatusNotFound, ""},
		{"POST", "/zrpc/run", http.StatusNotFound, ""},
		{"GET", "/unknown/x", http.StatusNotFound, ""},
		{"GET", "/cr%6D/contacts", http.StatusNotFound, ""},
		{"GET", "/crm//contacts", http.StatusNotFound, ""},
	} {
		if res := r.do(test.method, api, test.path, nil); res.Code != test.code || r.sent() != test.sent {
			t.Errorf("%s %s = %d %q, want %d %q", test.method, test.path, res.Code, r.sent(), test.code, test.sent)
		}
	}
	// A cookie path keeps its upstream path, which is the public one.
	if res := r.do("GET", api, "/crm/contacts", nil); res.Header().Get("Set-Cookie") != "session=1; Path=/crm" {
		t.Errorf("cookie %q", res.Header().Get("Set-Cookie"))
	}
	// The document still serves, and shows the paths without a prefix.
	if res := r.do("GET", api, "/openapi.yaml", nil); res.Code != http.StatusOK ||
		!strings.Contains(res.Body.String(), "\n  /crm/contacts:\n") || strings.Contains(res.Body.String(), "/suite/") {
		t.Errorf("document %d\n%s", res.Code, res.Body.String())
	}
}

func TestLegacyPrefixServesLikeTheCanonicalPath(t *testing.T) {
	origin := "https://app.example.net"
	for name, bindings := range map[string]upstreamBindings{
		"gateway CORS": rootBindings([]string{origin}, serviceBinding{}, serviceBinding{}),
		"no origins":   rootBindings(nil, serviceBinding{}, serviceBinding{}),
		"backendCORS":  rootBindings([]string{origin}, serviceBinding{BackendCORS: true}, serviceBinding{}),
		"backendAuth":  rootBindings(nil, serviceBinding{BackendAuth: true}, serviceBinding{}),
	} {
		r := newRootRig(t, bindings, rootRegs()...)
		for _, test := range []struct {
			method, path string
			headers      http.Header
		}{
			{"GET", "/crm/contacts?q=a%20b", http.Header{"Origin": {origin}, "X-Tenant": {"t"}}},
			{"GET", "/crm/contacts/a%20b", nil},
			{"HEAD", "/crm/contacts/7", nil},
			{"GET", "/crm/people/7", nil},
			{"GET", "/forms/f/", http.Header{"Origin": {origin}}},
			{"OPTIONS", "/crm/contacts/7", http.Header{"Origin": {origin}, "Access-Control-Request-Method": {"GET"}}},
			{"OPTIONS", "/crm/contacts", http.Header{"Origin": {origin}, "Access-Control-Request-Method": {"GET"}}},
			{"OPTIONS", "/crm/contacts/7", nil},
			{"POST", "/zrpc/run", nil},
			{"GET", "/crm/unknown", nil},
		} {
			want := r.do(test.method, api, test.path, test.headers)
			wantSent, wantURI := r.sent(), ""
			if r.authorizer != nil {
				wantURI = r.authorizer.Header.Get("X-Original-URI")
			}
			got := r.do(test.method, api, "/suite"+test.path, test.headers)
			gotURI := ""
			if r.authorizer != nil {
				gotURI = r.authorizer.Header.Get("X-Original-URI")
			}
			label := name + ": " + test.method + " " + test.path
			if got.Code != want.Code || r.sent() != wantSent || gotURI != wantURI {
				t.Errorf("%s: legacy %d %q %q, canonical %d %q %q", label, got.Code, r.sent(), gotURI, want.Code, wantSent, wantURI)
			}
			if req := r.upstream["suite"]; req != nil && bindings.Services["suite"].BackendAuth && req.Header.Get("X-Original-URI") != test.path {
				t.Errorf("%s: backend X-Original-URI %q", label, req.Header.Get("X-Original-URI"))
			}
			for _, header := range []string{"Access-Control-Allow-Origin", "Access-Control-Allow-Credentials", "Access-Control-Allow-Methods", "Set-Cookie"} {
				if got.Header().Get(header) != want.Header().Get(header) {
					t.Errorf("%s: %s %q, canonical %q", label, header, got.Header().Get(header), want.Header().Get(header))
				}
			}
			if got.Code == http.StatusNotFound {
				continue
			}
			link := want.Header().Get("Link")
			if link == "" {
				path, _, _ := strings.Cut(test.path, "?")
				link = "<" + path + `>; rel="successor-version"`
			}
			if got.Header().Get("Deprecation") != "true" || got.Header().Get("Link") != link {
				t.Errorf("%s: headers %v", label, got.Header())
			}
			if want.Header().Get("Deprecation") != "" && test.path != "/crm/people/7" {
				t.Errorf("%s: canonical path deprecated", label)
			}
		}
	}
}

func TestLegacyPrefixGuardsAndMetrics(t *testing.T) {
	r := newRootRig(t, rootBindings(nil, serviceBinding{}, serviceBinding{}), rootRegs()...)
	for _, path := range []string{
		"/sui%74e/crm/contacts", "/suite//crm/contacts", "/suite/crm/./contacts", "/suite/crm/%2e%2e/contacts",
		"/suite/crm/contacts/a%2Fb", "/suite", "/suite/", "/suite/sales/items", "/suite/suite/crm/contacts", "/suite/cr%6D/contacts",
	} {
		if res := r.do("GET", api, path, nil); res.Code != http.StatusNotFound || len(r.upstream) != 0 {
			t.Errorf("GET %s = %d %q", path, res.Code, r.sent())
		}
	}
	r.do("GET", api, "/suite/crm/contacts/1", nil)
	r.do("GET", api, "/suite/crm/contacts/2", nil)
	r.do("GET", api, "/suite/crm/people/2", nil)
	hits := map[string]uint64{}
	for _, metric := range r.h.g.aliasHits.list(r.h.active.Load()) {
		hits[metric.Service+" "+metric.Method+" "+metric.Path+" "+map[bool]string{true: "legacy", false: "alias"}[metric.Legacy]] = metric.Hits
	}
	want := map[string]uint64{
		"suite GET /suite/crm/contacts/{id} legacy": 2,
		"suite GET /suite/crm/people/{id} legacy":   1,
		"suite GET /crm/people/{id} alias":          1,
		"suite OPTIONS /crm/people/{id} alias":      0,
	}
	if !equalMaps(hits, want) {
		t.Errorf("hits %v, want %v", hits, want)
	}
}

func TestRootServiceLegacyHost(t *testing.T) {
	r := newRootRig(t, rootBindings(nil, serviceBinding{}, serviceBinding{}), rootRegs()...)
	const host = "suite.example.net"
	if res := r.do("GET", host, "/crm/contacts", nil); res.Code != http.StatusTeapot || r.sent() != "suite GET /crm/contacts" ||
		r.upstream["suite"].Host != host {
		t.Errorf("legacy host = %d %q", res.Code, r.sent())
	}
	// Only the root service's own segments: not another service's prefix,
	// nor its legacy prefix, nor an encoded segment.
	for _, path := range []string{"/sales/items", "/suite/crm/contacts", "/cr%6D/contacts", "/crm/unknown", "/unknown"} {
		if res := r.do("GET", host, path, nil); res.Code != http.StatusNotFound || len(r.upstream) != 0 {
			t.Errorf("legacy host GET %s = %d %q", path, res.Code, r.sent())
		}
	}
	// Without an accepted contract the root service's legacy host and legacy
	// prefix fail closed.
	closed := newRootRig(t, rootBindings(nil, serviceBinding{}, serviceBinding{}), contractFor("sales", "/items", "salesItems"))
	for _, test := range []struct{ host, path string }{{host, "/crm/contacts"}, {api, "/suite/crm/contacts"}} {
		if res := closed.do("GET", test.host, test.path, nil); res.Code != http.StatusServiceUnavailable {
			t.Errorf("closed %s%s = %d", test.host, test.path, res.Code)
		}
	}
	if res := closed.do("GET", api, "/crm/contacts", nil); res.Code != http.StatusNotFound {
		t.Errorf("closed root segment = %d", res.Code)
	}
}

func TestRootSegmentCollisions(t *testing.T) {
	bindings := rootBindings(nil, serviceBinding{}, serviceBinding{})
	bindings.Services["suite"] = withOrigin(bindings.Services["suite"])
	bindings.Services["sales"] = withOrigin(bindings.Services["sales"])
	reject := func(label, want string, regs ...registration) {
		t.Helper()
		_, report := compile(regs, bindings, nil)
		if rejection := report.services["suite"].rejection + report.services["crm"].rejection; !strings.Contains(rejection, want) {
			t.Errorf("%s: rejection %q, want %q", label, rejection, want)
		}
	}
	contract := func(extra string) registration {
		return registration{serviceName: "suite", rewrites: "[]", openAPI: strings.Replace(rootContract, "components:\n",
			strings.TrimPrefix(anonymousContract(extra, "extra"), "openapi: 3.1.0\npaths:\n")+"components:\n", 1)}
	}
	reject("bindings prefix", "path segment /sales collides with the prefix of bindings.services.sales", contract("/sales/x"))
	reject("own legacy prefix", "path segment /suite collides with a legacy prefix of bindings.services.suite", contract("/suite/x"))
	reject("OpenAPI path", "path segment /openapi.yaml collides with the OpenAPI YAML path", contract("/openapi.yaml"))
	reject("parameter segment", "needs a literal first path segment", contract("/{tenant}/x"))

	// A discovered service whose prefix is a root segment: the older
	// contract keeps it, either way round.
	older, newer := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		suite, crm time.Time
		rejected   string
	}{{older, newer, "crm"}, {newer, older, "suite"}} {
		suite := registration{serviceName: "suite", openAPI: rootContract, rewrites: "[]", created: test.suite}
		crm := clusterContract("crm", "/contacts", "crmContacts", "http://crm", "")
		crm.created = test.crm
		_, report := compile([]registration{suite, crm}, bindings, nil)
		rejected := report.services[test.rejected]
		other := map[string]string{"crm": "suite", "suite": "crm"}[test.rejected]
		if !strings.Contains(rejected.rejection, "prefix /crm is already used") || report.services[other].rejection != "" {
			t.Errorf("%s should lose: %+v %+v", test.rejected, rejected, report.services[other])
		}
	}

	// Legacy prefixes collide with prefixes and with each other.
	for label, mutate := range map[string]func(map[string]serviceBinding){
		"service prefix": func(s map[string]serviceBinding) {
			b := s["suite"]
			b.LegacyPrefixes = []string{"/sales"}
			s["suite"] = b
		},
		"two roots": func(s map[string]serviceBinding) {
			b := s["sales"]
			b.Prefix = "/"
			s["sales"] = b
		},
		"other legacy prefix": func(s map[string]serviceBinding) {
			b := s["sales"]
			b.LegacyPrefixes = []string{"/suite"}
			s["sales"] = b
		},
		"own prefix": func(s map[string]serviceBinding) {
			b := s["sales"]
			b.LegacyPrefixes = []string{"/sales"}
			s["sales"] = b
		},
		"reserved": func(s map[string]serviceBinding) {
			b := s["sales"]
			b.LegacyPrefixes = []string{"/openapi.yaml"}
			s["sales"] = b
		},
	} {
		changed := bindings
		changed.Services = map[string]serviceBinding{"suite": bindings.Services["suite"], "sales": bindings.Services["sales"]}
		mutate(changed.Services)
		if _, err := parseBindingsValue(changed); err == nil {
			t.Errorf("%s: bindings accepted", label)
		}
	}
	// A discovered contract may not take a legacy prefix as its prefix.
	_, report := compile([]registration{clusterContract("legacy", "/x", "legacyX", "http://legacy", "/suite")}, bindings, nil)
	if !strings.Contains(report.services["legacy"].rejection, "legacy prefix of bindings.services.suite") {
		t.Errorf("legacy prefix taken: %q", report.services["legacy"].rejection)
	}
}

func withOrigin(b serviceBinding) serviceBinding {
	b.Origin = "http://fixture.fixtures.svc.cluster.local:80"
	return b
}

func TestReportShowsRootRouting(t *testing.T) {
	bindings := rootBindings(nil, withOrigin(serviceBinding{}), withOrigin(serviceBinding{}))
	bindings.Authz = "http://authz.fixtures.svc.cluster.local:80"
	var out bytes.Buffer
	if ok, err := writeReport(&out, rootRegs(), bindings); err != nil || !ok {
		t.Fatalf("ok=%v err=%v\n%s", ok, err, out.String())
	}
	for _, line := range []string{
		"  routing: prefix=/ segments=/crm,/forms,/zrpc legacyPrefixes=/suite\n",
		"GET /crm/contacts suite public documented=yes -> proxy auth=authz\n",
		"ALIAS GET /crm/people/{id} suite -> GET /crm/contacts/{id} (unlisted, deprecated) documented=no => proxy auth=authz\n",
	} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("missing %q in\n%s", line, out.String())
		}
	}
	if strings.Count(out.String(), "  routing:") != 1 {
		t.Errorf("routing lines:\n%s", out.String())
	}
}

func TestRootReviewFixes(t *testing.T) {
	// A root service's cookies stay within its segments.
	headers := http.Header{"Set-Cookie": {"session=1; Path=/", "toss=1; Path=/sales", "kept=1; Path=/crm/x"}}
	rewriteServiceCookies(headers, serviceBinding{Prefix: "/", segments: []string{"/crm", "/forms"}})
	want := []string{"session=1; Path=/crm", "session=1; Path=/forms", "toss=1; Path=/crm", "toss=1; Path=/forms", "kept=1; Path=/crm/x"}
	if got := headers.Values("Set-Cookie"); !slices.Equal(got, want) {
		t.Errorf("cookies %q, want %q", got, want)
	}

	// The legacy-prefix link is escaped, so a path cannot add a link.
	r := newRootRig(t, rootBindings(nil, serviceBinding{}, serviceBinding{}), rootRegs()...)
	req := httptest.NewRequest("GET", "/suite/forms/x", nil)
	req.RequestURI = `/suite/forms/a>,<https:evil>;rel="successor-version"`
	req.URL.Path = `/suite/forms/a>,<https:evil>;rel="successor-version"`
	req.Host = api
	res := httptest.NewRecorder()
	r.h.g.serve(r.h.active.Load(), res, req)
	if link := res.Header().Get("Link"); res.Code != http.StatusTeapot || strings.Count(link, "<") != 1 || strings.Contains(link, "evil>") {
		t.Errorf("link %d %q", res.Code, link)
	}

	// The root's legacy host answers 404 for another service's closed prefix.
	bindings := rootBindings(nil, serviceBinding{}, serviceBinding{})
	bindings.Services["billing"] = serviceBinding{Prefix: "/billing", LegacyPrefixes: []string{"/pay"}}
	closed := newRootRig(t, bindings, rootRegs()...)
	for _, path := range []string{"/billing/x", "/pay/x"} {
		if res := closed.do("GET", "suite.example.net", path, nil); res.Code != http.StatusNotFound {
			t.Errorf("legacy host %s = %d", path, res.Code)
		}
		if res := closed.do("GET", api, path, nil); res.Code != http.StatusServiceUnavailable {
			t.Errorf("canonical %s = %d", path, res.Code)
		}
	}

	// Internal or unselected operations at / or with a literal such as
	// items:batch do not stop a root contract.
	contract := strings.Replace(rootContract, "components:\n", "  /:\n    get:\n      x-darban-visibility: internal\n  /items:batch:\n    post:\n      x-darban-visibility: internal\ncomponents:\n", 1)
	bindings = rootBindings(nil, withOrigin(serviceBinding{}), withOrigin(serviceBinding{}))
	_, report := compile([]registration{{serviceName: "suite", openAPI: contract, rewrites: "[]"}}, bindings, nil)
	if outcome := report.services["suite"]; outcome.rejection != "" || !slices.Contains(outcome.segments, "/items:batch") {
		t.Errorf("root contract: %q %v", outcome.rejection, outcome.segments)
	}

	// A disabled root whose segments change gets a new revision.
	disabled := rootBindings(nil, withOrigin(serviceBinding{Enabled: new(false)}), withOrigin(serviceBinding{}))
	first, _ := compile(rootRegs(), disabled, nil)
	more := rootRegs()
	more[0].openAPI = strings.Replace(rootContract, "components:\n", strings.TrimPrefix(anonymousContract("/newseg/x", "newseg"), "openapi: 3.1.0\npaths:\n")+"components:\n", 1)
	second, _ := compile(more, disabled, nil)
	if first.revision == second.revision || !slices.Contains(second.unserved, "/newseg") {
		t.Errorf("disabled root revision unchanged or segment open: %v", second.unserved)
	}

	// A rejected root without a last good contract is reported as 404, and
	// a legacy prefix's routing line names the default prefix.
	bindings = rootBindings(nil, withOrigin(serviceBinding{}), withOrigin(serviceBinding{}))
	bindings.Authz = "http://authz.fixtures.svc.cluster.local:80"
	bad := rootRegs()
	bad[0].openAPI = strings.Replace(rootContract, "components:\n", strings.TrimPrefix(anonymousContract("/sales/x", "hijack"), "openapi: 3.1.0\npaths:\n")+"components:\n", 1)
	shop := withOrigin(serviceBinding{LegacyPrefixes: []string{"/store"}})
	bindings.Services["shop"] = shop
	var out bytes.Buffer
	if _, err := writeReport(&out, bad, bindings); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"GET /crm/contacts suite public documented=no -> 404 unmatched\n", "  routing: prefix=/shop segments=- legacyPrefixes=/store\n"} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("missing %q in\n%s", line, out.String())
		}
	}
}
