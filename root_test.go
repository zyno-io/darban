package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// rootRig serves suite at the root, with the legacy prefix /suite and the
// legacy host suite.example.net, next to sales at /sales.
type rootRig struct {
	h          *skipHarness
	upstream   map[string]*http.Request
	authorizer *http.Request
	// extra are response headers every upstream adds.
	extra http.Header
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
			for header, values := range r.extra {
				w.Header()[header] = append(w.Header()[header], values...)
			}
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
			// The authorizer sees the URL as sent, which a signature covers.
			if wantURI != "" {
				wantURI = "/suite" + wantURI
			}
			if got.Code != want.Code || r.sent() != wantSent || gotURI != wantURI {
				t.Errorf("%s: legacy %d %q %q, canonical %d %q %q", label, got.Code, r.sent(), gotURI, want.Code, wantSent, wantURI)
			}
			if req := r.upstream["suite"]; req != nil && bindings.Services["suite"].BackendAuth && req.Header.Get("X-Original-URI") != "/suite"+test.path {
				t.Errorf("%s: backend X-Original-URI %q", label, req.Header.Get("X-Original-URI"))
			}
			// Cookies keep to the paths the request used.
			if cookie := want.Header().Get("Set-Cookie"); got.Header().Get("Set-Cookie") != strings.Replace(cookie, "Path=/", "Path=/suite/", 1) {
				t.Errorf("%s: Set-Cookie %q, canonical %q", label, got.Header().Get("Set-Cookie"), cookie)
			}
			for _, header := range []string{"Access-Control-Allow-Origin", "Access-Control-Allow-Credentials", "Access-Control-Allow-Methods"} {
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
		"/suite/crm/contacts/a%2Fb", "/suite", "/suite/", "/suite/sales/items", "/suite/suite/crm/contacts", "/suite/%73ales/items",
	} {
		if res := r.do("GET", api, path, nil); res.Code != http.StatusNotFound || len(r.upstream) != 0 {
			t.Errorf("GET %s = %d %q", path, res.Code, r.sent())
		}
	}
	// After the legacy prefix the first segment is matched decoded, as it
	// was when it came after /suite, but only within the same service.
	if res := r.do("GET", api, "/suite/cr%6D/contacts/1", nil); res.Code != http.StatusTeapot || r.sent() != "suite GET /crm/contacts/1" {
		t.Errorf("encoded segment after the legacy prefix = %d %q", res.Code, r.sent())
	}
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
	if res := r.do("GET", host, "/cr%6D/contacts", nil); res.Code != http.StatusTeapot || r.sent() != "suite GET /crm/contacts" {
		t.Errorf("legacy host encoded segment = %d %q", res.Code, r.sent())
	}
	for _, path := range []string{"/sales/items", "/%73ales/items", "/suite/crm/contacts", "/crm/unknown", "/unknown"} {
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
	rewriteServiceCookies(headers, serviceBinding{Prefix: "/", segments: []string{"/crm", "/forms"}}, "", "/crm/x")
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

// The authorizer sees a legacy-prefix request's URL as sent, so a signature
// over the URL the caller used verifies.
func TestLegacyPrefixKeepsTheSignedURL(t *testing.T) {
	bindings := rootBindings(nil, serviceBinding{}, serviceBinding{})
	r := newRootRig(t, bindings, rootRegs()...)
	// The authorizer accepts only a signature of the URL the caller sent.
	verify := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Authorization") != "Signed "+q.Header.Get("X-Original-URL") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(verify.Close)
	next := r.h.g.bindings
	next.Authz = verify.URL
	r.h.rec.gateway = r.h.g.withBindings(next, "signed", time.Now())
	r.h.g = r.h.rec.gateway
	r.h.apply(rootRegs()...)
	for _, path := range []string{"/suite/crm/contacts?q=1", "/crm/contacts?q=1"} {
		res := r.do("GET", api, path, http.Header{"Authorization": {"Signed https://" + api + path}})
		if res.Code != http.StatusTeapot || r.sent() != "suite GET /crm/contacts?q=1" {
			t.Errorf("signed %s = %d %q", path, res.Code, r.sent())
		}
	}
}

func TestLegacyPrefixCookiesAndLocation(t *testing.T) {
	root := serviceBinding{Prefix: "/", segments: []string{"/config", "/crm"}}
	sales := serviceBinding{Prefix: "/sales", Mount: "/api"}
	for _, test := range []struct {
		name            string
		binding         serviceBinding
		legacy, segment string
		cookies, want   []string
	}{
		{"root canonical", root, "", "/config",
			[]string{"a=1; Path=/", "b=1", "c=1; Path=rel", "d=1; Path=/crm/x"},
			[]string{"a=1; Path=/config", "a=1; Path=/crm", "b=1; Path=/config", "c=1; Path=/config", "d=1; Path=/crm/x"}},
		// Under a legacy prefix the browser's default path already stays in it.
		{"root legacy", root, "/suite", "",
			[]string{"a=1; Path=/", "b=1", "d=1; Path=/crm/x", "e=1; Path=/sales"},
			[]string{"a=1; Path=/suite/", "b=1", "d=1; Path=/suite/crm/x", "e=1; Path=/suite/sales"}},
		// A root path served by another service scopes its pathless cookie.
		{"root path to another service", sales, "", "/config",
			[]string{"a=1", "b=1; Path=/api/items"}, []string{"a=1; Path=/config", "b=1; Path=/sales/items"}},
		{"prefixed legacy", sales, "/shop", "",
			[]string{"a=1; Path=/api/items", "b=1; Path=/elsewhere", "c=1"},
			[]string{"a=1; Path=/shop/items", "b=1; Path=/shop", "c=1"}},
	} {
		headers := http.Header{"Set-Cookie": test.cookies}
		rewriteServiceCookies(headers, test.binding, test.legacy, test.segment)
		if got := headers.Values("Set-Cookie"); !slices.Equal(got, test.want) {
			t.Errorf("%s: cookies %q, want %q", test.name, got, test.want)
		}
	}
	target, _ := url.Parse("http://suite.fixtures.svc.cluster.local:80")
	for _, test := range []struct {
		name, legacy, location, want string
		binding                      serviceBinding
	}{
		{"root canonical", "", "http://suite.fixtures.svc.cluster.local:80/crm/contacts/7?x=1", "/crm/contacts/7?x=1", root},
		{"root legacy", "/suite", "http://suite.fixtures.svc.cluster.local:80/crm/contacts/7?x=1", "/suite/crm/contacts/7?x=1", root},
		{"root legacy relative", "/suite", "/crm/contacts", "/suite/crm/contacts", root},
		{"prefixed legacy", "/shop", "http://suite.fixtures.svc.cluster.local:80/api/items", "/shop/items", sales},
		{"elsewhere", "/suite", "https://example.net/crm", "https://example.net/crm", root},
	} {
		request := httptest.NewRequest("GET", "http://suite.fixtures.svc.cluster.local:80/crm/contacts", nil)
		response := &http.Response{Header: http.Header{"Location": {test.location}}, Request: request}
		rewriteServiceLocation(response, test.binding, target, test.legacy)
		if got := response.Header.Get("Location"); got != test.want {
			t.Errorf("%s: Location %q, want %q", test.name, got, test.want)
		}
	}
}

func TestRootServiceLimitsAndRewrites(t *testing.T) {
	bindings := rootBindings(nil, withOrigin(serviceBinding{}), withOrigin(serviceBinding{}))
	// At most 16 segments, since a host-wide cookie is set once per segment.
	var paths strings.Builder
	paths.WriteString("openapi: 3.1.0\npaths:\n")
	for i := range 17 {
		paths.WriteString(strings.TrimPrefix(anonymousContract(fmt.Sprintf("/s%d/x", i), fmt.Sprintf("op%d", i)), "openapi: 3.1.0\npaths:\n"))
	}
	_, report := compile([]registration{{serviceName: "suite", openAPI: paths.String(), rewrites: "[]"}}, bindings, nil)
	if rejection := report.services["suite"].rejection; !strings.Contains(rejection, "at most 16 first path segments, not 17") {
		t.Errorf("17 segments: %q", rejection)
	}
	// A root rewrite claims its from-path's segment too.
	rewrite := registration{serviceName: "suite", openAPI: rootContract,
		rewrites: `[{from: {method: GET, path: /sales/moved}, to: {serviceName: sales, path: /items}}]`}
	_, report = compile([]registration{rewrite, contractFor("sales", "/items", "salesItems")}, bindings, nil)
	if rejection := report.services["suite"].rejection; !strings.Contains(rejection, "path segment /sales collides with the prefix of bindings.services.sales; move those routes") {
		t.Errorf("rewrite into a reserved segment: %q", rejection)
	}
}

// A bindings reload that would stop a serving root service is refused, and
// the active bindings keep serving it.
func TestReloadKeepsTheRootService(t *testing.T) {
	r := newRootRig(t, rootBindings(nil, serviceBinding{}, serviceBinding{}), rootRegs()...)
	next := r.h.g.bindings
	next.Services = maps.Clone(next.Services)
	next.Services["forms"] = serviceBinding{Prefix: "/forms", Origin: next.Services["sales"].Origin}
	if _, err := r.h.rec.reloadBindings(next, "forms", time.Now()); err == nil ||
		!strings.Contains(err.Error(), "the bindings would stop the root service suite: ") || !strings.Contains(err.Error(), "path segment /forms") {
		t.Fatalf("reload: %v", err)
	}
	if _, taken := r.h.rec.gateway.bindings.Services["forms"]; taken {
		t.Error("the refused bindings became active")
	}
	if res := r.do("GET", api, "/forms/f", nil); res.Code != http.StatusTeapot {
		t.Errorf("root service after the refused reload = %d", res.Code)
	}
	// One-shot checks name the cause.
	var out bytes.Buffer
	next.Authz = "http://authz.fixtures.svc.cluster.local:80"
	writeReport(&out, rootRegs(), next)
	if !strings.Contains(out.String(), "rejected: service suite: path segment /forms collides with the prefix of bindings.services.forms; move those routes out of the root contract") {
		t.Errorf("report:\n%s", out.String())
	}
	// A reload that leaves the root service alone applies.
	harmless := r.h.g.bindings
	harmless.Services = maps.Clone(harmless.Services)
	harmless.Services["billing"] = serviceBinding{Prefix: "/billing", Origin: harmless.Services["sales"].Origin}
	if _, err := r.h.rec.reloadBindings(harmless, "billing", time.Now()); err != nil {
		t.Fatalf("harmless reload: %v", err)
	}
}

// A legacy prefix of a prefixed service serves its paths under the prefix.
func TestPrefixedLegacyPrefixServes(t *testing.T) {
	r := newRootRig(t, rootBindings(nil, serviceBinding{}, serviceBinding{LegacyPrefixes: []string{"/shop"}}), rootRegs()...)
	res := r.do("GET", api, "/shop/items?x=1", nil)
	if res.Code != http.StatusTeapot || r.sent() != "sales GET /items?x=1" || res.Header().Get("Deprecation") != "true" ||
		res.Header().Get("Link") != `</sales/items>; rel="successor-version"` {
		t.Errorf("legacy prefix = %d %q %v", res.Code, r.sent(), res.Header())
	}
	for _, path := range []string{"/shop/crm/contacts", "/shop", "/sh%6Fp/items"} {
		if res := r.do("GET", api, path, nil); res.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d", path, res.Code)
		}
	}
}

// A new pod whose bindings take a segment from the root service stays
// unready, so a rollout stalls, until the root contract gives it up.
func TestRootLossKeepsANewPodUnready(t *testing.T) {
	bindings := rootBindings(nil, serviceBinding{}, serviceBinding{})
	bindings.Services["forms"] = serviceBinding{Prefix: "/forms"}
	r := newRootRig(t, bindings, rootRegs()...)
	if r.h.active.Load() == nil || r.h.rec.ready.Load() {
		t.Fatal("a pod that lost its root service is ready")
	}
	if status := r.h.status()["suite"]; !strings.Contains(status.Reason, "path segment /forms collides with the prefix of bindings.services.forms") {
		t.Errorf("status %+v", status)
	}
	moved := rootRegs()
	moved[0].openAPI = strings.Replace(rootContract, "  /forms/{id}:", "  /formsx/{id}:", 1)
	r.h.apply(moved...)
	if !r.h.rec.ready.Load() {
		t.Fatal("not ready once the root contract moved its routes")
	}
	// Readiness, once reached, never goes back for this.
	r.h.apply(rootRegs()...)
	if !r.h.rec.ready.Load() {
		t.Error("a ready pod became unready")
	}
}

// A refused root-loss reload is tried again once the contracts change, so
// the bindings apply after the operator moves the routes.
func TestRefusedRootReloadAppliesAfterTheContractsChange(t *testing.T) {
	origin := teapotUpstream(t)
	body := func(extra string) string {
		return fmt.Sprintf(`{"hostname": "api.example.net", "services": {"suite": {"prefix": "/", "legacyPrefixes": ["/suite"], "origin": %q},
			"sales": {"prefix": "/sales", "origin": %q}%s}}`, origin, origin, extra)
	}
	files := newConfigMapDir(t, body(""))
	bindings, revision, err := readBindings(files.path(), true, true)
	if err != nil {
		t.Fatal(err)
	}
	var active atomic.Pointer[snapshot]
	g := newGateway(bindings)
	rec := &reconciler{gateway: g, active: &active}
	var regs atomic.Pointer[[]registration]
	setContracts := func(list ...registration) {
		regs.Store(&list)
		rec.apply(func() ([]registration, error) { return *regs.Load(), nil })
	}
	setContracts(rootRegs()...)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); rec.watchBindings(ctx, files.path(), true, revision, 5*time.Millisecond) }()
	t.Cleanup(func() { cancel(); <-done })
	waitFor := func(what string, predicate func() bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); !predicate(); time.Sleep(2 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
		}
	}
	formsActive := func() bool {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		_, ok := rec.gateway.bindings.Services["forms"]
		return ok
	}
	files.write(body(`, "forms": {"prefix": "/forms", "origin": "` + origin + `"}`))
	waitFor("the refusal", func() bool {
		err, _ := g.bindingsStatus.read()
		return err != nil && strings.Contains(err.Message, "would stop the root service suite")
	})
	parses := rec.bindingsParses.Load()
	time.Sleep(50 * time.Millisecond)
	if formsActive() || rec.bindingsParses.Load() != parses {
		t.Fatalf("refused content applied or was parsed again: %d -> %d", parses, rec.bindingsParses.Load())
	}
	moved := rootRegs()
	moved[0].openAPI = strings.Replace(rootContract, "  /forms/{id}:", "  /formsx/{id}:", 1)
	setContracts(moved...)
	waitFor("the bindings to apply", formsActive)
}

// Under a legacy prefix, a response of another service, through an alias,
// keeps that service's paths; a pathless cookie keeps the browser's default,
// and the successor link names the decoded path.
func TestLegacyPrefixResponsesFollowTheirService(t *testing.T) {
	regs := rootRegs()
	regs[0].rewrites = `[{from: {method: GET, path: /crm/moved}, to: {serviceName: sales, path: /items}},
		{from: {method: GET, path: /moved}, to: {serviceName: sales, path: /items}}]`
	r := newRootRig(t, rootBindings(nil, serviceBinding{}, serviceBinding{}), regs...)
	r.extra = http.Header{"Location": {"/items/next"}, "Set-Cookie": {"np=1"}}
	for _, test := range []struct {
		path, location string
		cookies        []string
	}{
		{"/suite/crm/moved", "/sales/items/next", []string{"session=1; Path=/sales/crm", "np=1"}},
		{"/crm/moved", "/sales/items/next", []string{"session=1; Path=/sales/crm", "np=1; Path=/crm"}},
		// A one-segment root path served by another service scopes its
		// pathless cookie to that segment, not to /.
		{"/moved", "/sales/items/next", []string{"session=1; Path=/sales/crm", "np=1; Path=/moved"}},
		{"/suite/moved", "/sales/items/next", []string{"session=1; Path=/sales/crm", "np=1"}},
		// The root service's own responses keep to the legacy prefix, and a
		// pathless cookie stays as the backend sent it, as before.
		{"/suite/crm/contacts", "/suite/items/next", []string{"session=1; Path=/suite/crm", "np=1"}},
	} {
		res := r.do("GET", api, test.path, nil)
		if res.Code != http.StatusTeapot || res.Header().Get("Location") != test.location || !slices.Equal(res.Header().Values("Set-Cookie"), test.cookies) {
			t.Errorf("%s = %d Location %q cookies %q", test.path, res.Code, res.Header().Get("Location"), res.Header().Values("Set-Cookie"))
		}
	}
	if res := r.do("GET", api, "/suite/%63rm/contacts", nil); res.Header().Get("Link") != `</crm/contacts>; rel="successor-version"` {
		t.Errorf("encoded segment link %q", res.Header().Get("Link"))
	}
}

// An extra route's public path can differ from its upstream path. On a
// root service, one under its own legacy prefix claims no root segment and is
// served as written, ahead of the legacy prefix's mapping.
func TestRewrittenExtraRoutes(t *testing.T) {
	suite := serviceBinding{ExtraRoutes: []extraRoute{
		{Method: "GET", Path: "/healthz", From: "/suite/healthz", Auth: extraAuthNone},
		{Method: "GET", Path: "/whoami", From: "/suite/whoami", Auth: extraAuthGateway},
	}}
	sales := serviceBinding{ExtraRoutes: []extraRoute{
		{Method: "GET", Path: "/internal/status", From: "/sales/status", Auth: extraAuthNone},
		{Method: "GET", Path: "/files/{name}", From: "/sales/docs/{name}", Auth: extraAuthNone},
	}}
	r := newRootRig(t, rootBindings(nil, suite, sales), rootRegs()...)
	status := r.h.status()["suite"]
	if !slices.Equal(status.Segments, []string{"/crm", "/forms", "/zrpc"}) ||
		!slices.Contains(status.ExtraRoutes, extraRouteStatus{"GET", "/suite/healthz", "/healthz"}) {
		t.Errorf("status %+v", status)
	}
	for _, test := range []struct {
		host, path string
		code       int
		sent       string
	}{
		{api, "/suite/healthz", http.StatusTeapot, "suite GET /healthz"},
		{api, "/sales/status", http.StatusTeapot, "sales GET /internal/status"},
		{api, "/sales/docs/a%20b", http.StatusTeapot, "sales GET /files/a%20b"},
		{api, "/healthz", http.StatusNotFound, ""},
		{api, "/sales/internal/status", http.StatusNotFound, ""},
		{api, "/sales/files/a", http.StatusNotFound, ""},
		{"suite.example.net", "/healthz", http.StatusNotFound, ""},
		{"suite.example.net", "/suite/healthz", http.StatusNotFound, ""},
		// The legacy prefix still maps every other path.
		{api, "/suite/crm/contacts", http.StatusTeapot, "suite GET /crm/contacts"},
	} {
		if res := r.do("GET", test.host, test.path, nil); res.Code != test.code || r.sent() != test.sent {
			t.Errorf("%s%s = %d %q", test.host, test.path, res.Code, r.sent())
		}
	}
	// A route of its own is not deprecated, and the authorizer sees the
	// public URL as sent.
	res := r.do("GET", api, "/suite/whoami?x=1", nil)
	if res.Code != http.StatusTeapot || r.sent() != "suite GET /whoami?x=1" || res.Header().Get("Deprecation") != "" ||
		r.authorizer == nil || r.authorizer.Header.Get("X-Original-URI") != "/suite/whoami?x=1" {
		t.Errorf("whoami = %d %q %v", res.Code, r.sent(), res.Header())
	}

	bindings := rootBindings(nil, withOrigin(suite), withOrigin(sales))
	bindings.Authz = "http://authz.fixtures.svc.cluster.local:80"
	var out bytes.Buffer
	writeReport(&out, rootRegs(), bindings)
	for _, line := range []string{"GET /suite/healthz suite extra auth=none upstream=/healthz -> proxy auth=none\n",
		"GET /sales/docs/{name} sales extra auth=none upstream=/files/{name} -> proxy auth=none\n",
		"  routing: prefix=/ segments=/crm,/forms,/zrpc legacyPrefixes=/suite\n"} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("missing %q in\n%s", line, out.String())
		}
	}

	// Without the legacy prefix, /suite is a segment the root service owns,
	// which another service's prefix may not take.
	plain := rootBindings(nil, withOrigin(suite), withOrigin(serviceBinding{}))
	plain.Authz = bindings.Authz
	plain.Services["suite"] = func(b serviceBinding) serviceBinding { b.LegacyPrefixes = nil; return b }(plain.Services["suite"])
	_, report := compile(rootRegs(), plain, nil)
	if outcome := report.services["suite"]; outcome.rejection != "" || !slices.Equal(outcome.segments, []string{"/crm", "/forms", "/suite", "/zrpc"}) {
		t.Errorf("without legacy prefixes: %q %v", outcome.rejection, outcome.segments)
	}
	plain.Services["other"] = withOrigin(serviceBinding{Prefix: "/suite"})
	_, report = compile(rootRegs(), plain, nil)
	if rejection := report.services["suite"].rejection; !strings.Contains(rejection, "path segment /suite collides with the prefix of bindings.services.other") {
		t.Errorf("collision without legacy prefixes: %q", rejection)
	}
}

func TestRewrittenExtraRouteValidation(t *testing.T) {
	base := rootBindings(nil, withOrigin(serviceBinding{}), withOrigin(serviceBinding{}))
	base.Authz = "http://authz.fixtures.svc.cluster.local:80"
	with := func(service string, extras ...extraRoute) upstreamBindings {
		bindings := base
		bindings.Services = maps.Clone(base.Services)
		binding := bindings.Services[service]
		binding.ExtraRoutes = extras
		bindings.Services[service] = binding
		return bindings
	}
	// A public path of its own collides with any route of the same shape.
	regs := rootRegs()
	regs[0].rewrites = `[{from: {method: GET, path: '/crm/moved/{id}'}, to: {serviceName: sales, path: '/items/{id}'}}]`
	for name, test := range map[string]struct {
		service string
		extras  []extraRoute
		want    string
	}{
		"operation": {"suite", []extraRoute{{Method: "GET", Path: "/x/{a}", From: "/crm/contacts/{a}", Auth: extraAuthNone}}, "has the same path shape as the route GET /crm/contacts/{id}"},
		"alias":     {"suite", []extraRoute{{Method: "GET", Path: "/x/{a}", From: "/crm/people/{a}", Auth: extraAuthNone}}, "GET /crm/people/{id} has the same path shape as the route GET /crm/people/{a}"},
		"rewrite":   {"suite", []extraRoute{{Method: "GET", Path: "/x/{a}", From: "/crm/moved/{a}", Auth: extraAuthNone}}, "GET /crm/moved/{id} has the same path shape as the route GET /crm/moved/{a}"},
		"extra": {"suite", []extraRoute{{Method: "GET", Path: "/x", From: "/forms/x", Auth: extraAuthNone}, {Method: "GET", Path: "/forms/x", Auth: extraAuthNone}},
			"has the same path shape as the route GET /forms/x"},
		"outside the prefix": {"sales", []extraRoute{{Method: "GET", Path: "/x", From: "/shop/x", Auth: extraAuthNone}}, "outside the prefix /sales"},
	} {
		_, report := compile(regs, with(test.service, test.extras...), nil)
		if rejection := report.services[test.service].rejection; !strings.Contains(rejection, test.want) {
			t.Errorf("%s: rejection %q, want %q", name, rejection, test.want)
		}
	}
	for name, extra := range map[string]extraRoute{
		"parameter names": {Method: "GET", Path: "/x/{a}", From: "/sales/y/{b}", Auth: extraAuthNone},
		"subtree":         {Method: "GET", Path: "/x/*", From: "/sales/y", Auth: extraAuthNone},
		"not a path":      {Method: "GET", Path: "/x", From: "sales/y", Auth: extraAuthNone},
	} {
		if _, err := parseBindingsValue(with("sales", extra)); err == nil || !strings.Contains(err.Error(), "from ") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An extra route without one keeps today's rule: an operation of the same
	// shape keeps its path.
	if _, report := compile(rootRegs(), with("suite", extraRoute{Method: "GET", Path: "/crm/contacts", Auth: extraAuthNone}), nil); report.services["suite"].rejection != "" {
		t.Errorf("plain extra route: %q", report.services["suite"].rejection)
	}
}
