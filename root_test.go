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

// rootRig serves suite at the root, with the alternate host suite.example.net,
// next to sales at /sales.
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
	suite.Prefix, suite.AlternateHosts = "/", []string{"suite.example.net"}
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
	if status := r.h.status()["suite"]; status.Rejected || !slices.Equal(status.Segments, []string{"/crm", "/forms", "/zrpc"}) {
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

func TestRootServiceAlternateHost(t *testing.T) {
	r := newRootRig(t, rootBindings(nil, serviceBinding{}, serviceBinding{}), rootRegs()...)
	const host = "suite.example.net"
	if res := r.do("GET", host, "/crm/contacts", nil); res.Code != http.StatusTeapot || r.sent() != "suite GET /crm/contacts" ||
		r.upstream["suite"].Host != host {
		t.Errorf("alternate host = %d %q", res.Code, r.sent())
	}
	// Only the root service's own segments: not another service's prefix,
	// nor an encoded segment.
	if res := r.do("GET", host, "/cr%6D/contacts", nil); res.Code != http.StatusTeapot || r.sent() != "suite GET /crm/contacts" {
		t.Errorf("alternate host encoded segment = %d %q", res.Code, r.sent())
	}
	for _, path := range []string{"/sales/items", "/%73ales/items", "/suite/crm/contacts", "/crm/unknown", "/unknown"} {
		if res := r.do("GET", host, path, nil); res.Code != http.StatusNotFound || len(r.upstream) != 0 {
			t.Errorf("alternate host GET %s = %d %q", path, res.Code, r.sent())
		}
	}
	// Without an accepted contract the root service's alternate host fails
	// closed.
	closed := newRootRig(t, rootBindings(nil, serviceBinding{}, serviceBinding{}), contractFor("sales", "/items", "salesItems"))
	if res := closed.do("GET", host, "/crm/contacts", nil); res.Code != http.StatusServiceUnavailable {
		t.Errorf("closed %s/crm/contacts = %d", host, res.Code)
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

	// Two root services are rejected.
	changed := bindings
	changed.Authz = "http://authz.fixtures.svc.cluster.local:80"
	changed.Services = map[string]serviceBinding{"suite": bindings.Services["suite"], "sales": bindings.Services["sales"]}
	two := changed.Services["sales"]
	two.Prefix = "/"
	changed.Services["sales"] = two
	if _, err := parseBindingsValue(changed); err == nil || !strings.Contains(err.Error(), "at most one service may have the prefix /") {
		t.Errorf("two roots: err = %v", err)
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
		"  routing: prefix=/ segments=/crm,/forms,/zrpc\n",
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
	rewriteServiceCookies(headers, serviceBinding{Prefix: "/", segments: []string{"/crm", "/forms"}}, "/crm/x")
	want := []string{"session=1; Path=/crm", "session=1; Path=/forms", "toss=1; Path=/crm", "toss=1; Path=/forms", "kept=1; Path=/crm/x"}
	if got := headers.Values("Set-Cookie"); !slices.Equal(got, want) {
		t.Errorf("cookies %q, want %q", got, want)
	}

	// The root's alternate host answers 404 for another service's closed prefix.
	bindings := rootBindings(nil, serviceBinding{}, serviceBinding{})
	bindings.Services["billing"] = serviceBinding{Prefix: "/billing"}
	closed := newRootRig(t, bindings, rootRegs()...)
	if res := closed.do("GET", "suite.example.net", "/billing/x", nil); res.Code != http.StatusNotFound {
		t.Errorf("alternate host /billing/x = %d", res.Code)
	}
	if res := closed.do("GET", api, "/billing/x", nil); res.Code != http.StatusServiceUnavailable {
		t.Errorf("canonical /billing/x = %d", res.Code)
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

	// A rejected root without a last good contract is reported as 404.
	bindings = rootBindings(nil, withOrigin(serviceBinding{}), withOrigin(serviceBinding{}))
	bindings.Authz = "http://authz.fixtures.svc.cluster.local:80"
	bad := rootRegs()
	bad[0].openAPI = strings.Replace(rootContract, "components:\n", strings.TrimPrefix(anonymousContract("/sales/x", "hijack"), "openapi: 3.1.0\npaths:\n")+"components:\n", 1)
	var out bytes.Buffer
	if _, err := writeReport(&out, bad, bindings); err != nil {
		t.Fatal(err)
	}
	if line := "GET /crm/contacts suite public documented=no -> 404 unmatched\n"; !strings.Contains(out.String(), line) {
		t.Errorf("missing %q in\n%s", line, out.String())
	}
}

func TestRootCookiesAndLocation(t *testing.T) {
	root := serviceBinding{Prefix: "/", segments: []string{"/config", "/crm"}}
	sales := serviceBinding{Prefix: "/sales", Mount: "/api"}
	for _, test := range []struct {
		name          string
		binding       serviceBinding
		segment       string
		cookies, want []string
	}{
		{"root canonical", root, "/config",
			[]string{"a=1; Path=/", "b=1", "c=1; Path=rel", "d=1; Path=/crm/x"},
			[]string{"a=1; Path=/config", "a=1; Path=/crm", "b=1; Path=/config", "c=1; Path=/config", "d=1; Path=/crm/x"}},
		// A root path served by another service scopes its pathless cookie.
		{"root path to another service", sales, "/config",
			[]string{"a=1", "b=1; Path=/api/items"}, []string{"a=1; Path=/config", "b=1; Path=/sales/items"}},
	} {
		headers := http.Header{"Set-Cookie": test.cookies}
		rewriteServiceCookies(headers, test.binding, test.segment)
		if got := headers.Values("Set-Cookie"); !slices.Equal(got, test.want) {
			t.Errorf("%s: cookies %q, want %q", test.name, got, test.want)
		}
	}
	target, _ := url.Parse("http://suite.fixtures.svc.cluster.local:80")
	for _, test := range []struct {
		name, location, want string
		binding              serviceBinding
	}{
		{"root canonical", "http://suite.fixtures.svc.cluster.local:80/crm/contacts/7?x=1", "/crm/contacts/7?x=1", root},
		{"elsewhere", "https://example.net/crm", "https://example.net/crm", root},
	} {
		request := httptest.NewRequest("GET", "http://suite.fixtures.svc.cluster.local:80/crm/contacts", nil)
		response := &http.Response{Header: http.Header{"Location": {test.location}}, Request: request}
		rewriteServiceLocation(response, test.binding, target)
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
		return fmt.Sprintf(`{"hostname": "api.example.net", "services": {"suite": {"prefix": "/", "origin": %q},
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

// A response of another service, through an alias, keeps that service's
// paths; a pathless cookie on a root segment is scoped to the segment.
func TestRootResponsesFollowTheirService(t *testing.T) {
	regs := rootRegs()
	regs[0].rewrites = `[{from: {method: GET, path: /crm/moved}, to: {serviceName: sales, path: /items}},
		{from: {method: GET, path: /moved}, to: {serviceName: sales, path: /items}}]`
	r := newRootRig(t, rootBindings(nil, serviceBinding{}, serviceBinding{}), regs...)
	r.extra = http.Header{"Location": {"/items/next"}, "Set-Cookie": {"np=1"}}
	for _, test := range []struct {
		path, location string
		cookies        []string
	}{
		{"/crm/moved", "/sales/items/next", []string{"session=1; Path=/sales/crm", "np=1; Path=/crm"}},
		// A one-segment root path served by another service scopes its
		// pathless cookie to that segment, not to /.
		{"/moved", "/sales/items/next", []string{"session=1; Path=/sales/crm", "np=1; Path=/moved"}},
		// The root service's own responses keep their paths.
		{"/crm/contacts", "/items/next", []string{"session=1; Path=/crm", "np=1; Path=/crm"}},
	} {
		res := r.do("GET", api, test.path, nil)
		if res.Code != http.StatusTeapot || res.Header().Get("Location") != test.location || !slices.Equal(res.Header().Values("Set-Cookie"), test.cookies) {
			t.Errorf("%s = %d Location %q cookies %q", test.path, res.Code, res.Header().Get("Location"), res.Header().Values("Set-Cookie"))
		}
	}
}

// An extra route's public path can differ from its upstream path. On a root
// service, a route claims its public path's first segment like any other.
func TestRewrittenExtraRoutes(t *testing.T) {
	suite := serviceBinding{ExtraRoutes: []extraRoute{
		{Method: "GET", Path: "/healthz", Auth: extraAuthNone},
		{Method: "GET", Path: "/internal/whoami", From: "/whoami", Auth: extraAuthGateway},
	}}
	sales := serviceBinding{ExtraRoutes: []extraRoute{
		{Method: "GET", Path: "/internal/status", From: "/sales/status", Auth: extraAuthNone},
		{Method: "GET", Path: "/files/{name}", From: "/sales/docs/{name}", Auth: extraAuthNone},
	}}
	r := newRootRig(t, rootBindings(nil, suite, sales), rootRegs()...)
	status := r.h.status()["suite"]
	if !slices.Equal(status.Segments, []string{"/crm", "/forms", "/healthz", "/whoami", "/zrpc"}) ||
		!slices.Contains(status.ExtraRoutes, extraRouteStatus{"GET", "/whoami", "/internal/whoami"}) {
		t.Errorf("status %+v", status)
	}
	for _, test := range []struct {
		host, path string
		code       int
		sent       string
	}{
		{api, "/healthz", http.StatusTeapot, "suite GET /healthz"},
		{api, "/whoami", http.StatusTeapot, "suite GET /internal/whoami"},
		{api, "/sales/status", http.StatusTeapot, "sales GET /internal/status"},
		{api, "/sales/docs/a%20b", http.StatusTeapot, "sales GET /files/a%20b"},
		{api, "/internal/whoami", http.StatusNotFound, ""},
		{api, "/sales/internal/status", http.StatusNotFound, ""},
		{api, "/sales/files/a", http.StatusNotFound, ""},
		{"suite.example.net", "/healthz", http.StatusTeapot, "suite GET /healthz"},
		{"suite.example.net", "/internal/whoami", http.StatusNotFound, ""},
	} {
		if res := r.do("GET", test.host, test.path, nil); res.Code != test.code || r.sent() != test.sent {
			t.Errorf("%s%s = %d %q", test.host, test.path, res.Code, r.sent())
		}
	}
	// The authorizer sees the public URL as sent.
	res := r.do("GET", api, "/whoami?x=1", nil)
	if res.Code != http.StatusTeapot || r.sent() != "suite GET /internal/whoami?x=1" ||
		r.authorizer == nil || r.authorizer.Header.Get("X-Original-URI") != "/whoami?x=1" {
		t.Errorf("whoami = %d %q %v", res.Code, r.sent(), res.Header())
	}

	bindings := rootBindings(nil, withOrigin(suite), withOrigin(sales))
	bindings.Authz = "http://authz.fixtures.svc.cluster.local:80"
	var out bytes.Buffer
	writeReport(&out, rootRegs(), bindings)
	for _, line := range []string{"GET /healthz suite extra auth=none -> proxy auth=none\n",
		"GET /whoami suite extra auth=gateway upstream=/internal/whoami -> proxy auth=authz\n",
		"GET /sales/docs/{name} sales extra auth=none upstream=/files/{name} -> proxy auth=none\n",
		"  routing: prefix=/ segments=/crm,/forms,/healthz,/whoami,/zrpc\n"} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("missing %q in\n%s", line, out.String())
		}
	}

	// A public path's segment is the root service's, which another
	// service's prefix may not take.
	taken := rootBindings(nil, withOrigin(suite), withOrigin(sales))
	taken.Authz = bindings.Authz
	taken.Services["other"] = withOrigin(serviceBinding{Prefix: "/whoami"})
	_, report := compile(rootRegs(), taken, nil)
	if rejection := report.services["suite"].rejection; !strings.Contains(rejection, "path segment /whoami collides with the prefix of bindings.services.other") {
		t.Errorf("collision: %q", rejection)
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
