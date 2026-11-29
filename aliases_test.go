package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// aliasRig serves shop and sales, each with its own upstream, and records
// what each upstream and the authorizer receive.
type aliasRig struct {
	t          *testing.T
	h          *skipHarness
	upstream   map[string]*http.Request
	authorized bool
}

func newAliasRig(t *testing.T, browserOrigins []string, shop, sales serviceBinding, regs ...registration) *aliasRig {
	t.Helper()
	r := &aliasRig{t: t, upstream: map[string]*http.Request{}}
	backend := func(name string) string {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			r.upstream[name] = q.Clone(q.Context())
			w.WriteHeader(http.StatusTeapot)
		}))
		t.Cleanup(server.Close)
		return server.URL
	}
	authz := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		r.authorized = true
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(authz.Close)
	shop.Prefix, shop.Origin = "/shop", backend("shop")
	sales.Prefix, sales.Origin = "/sales", backend("sales")
	bindings := upstreamBindings{
		Hostname: "api.example.net", Authz: authz.URL, BrowserOrigins: browserOrigins,
		Authorization: authorizationConfig{Path: "/authz"},
		OpenAPI:       openAPIConfig{YAMLPath: "/openapi.yaml"},
		Services:      map[string]serviceBinding{"shop": shop, "sales": sales},
	}
	validateServices(t, bindings)
	r.h = newSkipHarness(t, bindings)
	r.h.apply(regs...)
	for name, status := range r.h.status() {
		if status.Rejected {
			t.Fatalf("%s rejected: %+v", name, status.LastRejection)
		}
	}
	return r
}

func (r *aliasRig) do(method, host, target string, headers http.Header) *httptest.ResponseRecorder {
	clear(r.upstream)
	r.authorized = false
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

// sent returns the one upstream request, as service, method and path.
func (r *aliasRig) sent() string {
	if len(r.upstream) != 1 {
		return ""
	}
	for name, req := range r.upstream {
		return name + " " + req.Method + " " + req.URL.Path
	}
	return ""
}

const shopAliasContract = `openapi: 3.1.0
paths:
  /tabs/{tabId}/receipt:
    get:
      operationId: getReceipt
      security: [{account: []}]
      x-darban-aliases:
        - path: /public/tabs/{tabId}/receipt
          deprecated: true
          sunset: 2027-01-01T00:00:00Z
        - {path: '/legacy/{tabId}', visibility: public}
      responses: {'200': {description: OK}}
  /items/{id}:
    get:
      operationId: getItem
      security: []
      x-darban-policy: anonymous
      responses: {'200': {description: OK}}
    options:
      operationId: itemOptions
      security: []
      x-darban-policy: anonymous
      responses: {'204': {description: OK}}
    post:
      operationId: postItem
      security: [{account: []}]
      x-darban-aliases: [{path: '/public/items/{id}'}]
      responses: {'200': {description: OK}}
  /secret/{id}:
    get:
      x-darban-visibility: internal
      x-darban-aliases: [{path: '/public/secret/{id}'}]
components:
  securitySchemes:
    account: {type: http, scheme: bearer}
`

const salesAliasContract = `openapi: 3.1.0
paths:
  /receipts/{tabId}:
    get:
      operationId: salesReceipt
      security: [{account: []}]
      responses: {'200': {description: OK}}
    options:
      operationId: salesReceiptOptions
      security: []
      x-darban-policy: anonymous
      responses: {'204': {description: OK}}
components:
  securitySchemes:
    account: {type: http, scheme: bearer}
`

// shopRewrites moves a shop path to sales and aliases a shop item path.
const shopRewrites = `[
  {from: {method: GET, path: '/shop/public/receipts/{tabId}'}, to: {serviceName: sales, path: '/receipts/{tabId}'}, deprecated: true},
  {from: {method: GET, path: '/shop/old/items/{id}'}, to: {serviceName: shop, path: '/items/{id}'}, visibility: public, sunset: 'Fri, 01 Jan 2027 00:00:00 GMT'}
]`

func aliasRegs() []registration {
	return []registration{
		{serviceName: "shop", openAPI: shopAliasContract, rewrites: shopRewrites},
		{serviceName: "sales", openAPI: salesAliasContract, rewrites: "[]"},
	}
}

func TestTemplatedAliasesForwardTheirParameters(t *testing.T) {
	r := newAliasRig(t, nil, serviceBinding{}, serviceBinding{}, aliasRegs()...)
	for _, test := range []struct {
		method, path, sent string
		authorized         bool
	}{
		{"GET", "/shop/public/tabs/t%201/receipt", "shop GET /tabs/t 1/receipt", true},
		{"GET", "/shop/legacy/42", "shop GET /tabs/42/receipt", true},
		{"POST", "/shop/public/items/7", "shop POST /items/7", true},
		{"GET", "/shop/old/items/7/", "shop GET /items/7/", false},
		{"GET", "/shop/public/receipts/99", "sales GET /receipts/99", true},
		// HEAD follows GET, as for operations.
		{"HEAD", "/shop/legacy/42", "shop GET /tabs/42/receipt", true},
	} {
		res := r.do(test.method, api, test.path, nil)
		if res.Code != http.StatusTeapot || r.sent() != test.sent || r.authorized != test.authorized {
			t.Errorf("%s %s = %d %q authorized=%v, want %q authorized=%v", test.method, test.path, res.Code, r.sent(), r.authorized, test.sent, test.authorized)
		}
	}
	// The alias of an internal operation is denied like it, and the guards
	// apply to aliases: non-canonical paths, encoded separators in a
	// parameter and an encoded prefix return 404.
	for _, path := range []string{
		"/shop/public/secret/1", "/shop/secret/1",
		"/shop/legacy/./42", "/shop/legacy//42", "/shop/legacy/a%2Fb", "/shop/legacy/%2e%2e",
		"/sh%6Fp/legacy/42", "/shop/legacy/42/x", "/shop/public/tabs/1",
	} {
		if res := r.do("GET", api, path, nil); res.Code != http.StatusNotFound || len(r.upstream) != 0 {
			t.Errorf("GET %s = %d, upstream %q", path, res.Code, r.sent())
		}
	}
	// Only the alias's own method is routed.
	if res := r.do("DELETE", api, "/shop/legacy/42", nil); res.Code != http.StatusNotFound {
		t.Errorf("DELETE alias = %d", res.Code)
	}
}

func TestAliasHeadersAndMetrics(t *testing.T) {
	r := newAliasRig(t, nil, serviceBinding{AlternateHosts: []string{"shop.example.net"}}, serviceBinding{}, aliasRegs()...)
	res := r.do("GET", api, "/shop/public/tabs/a%20b/receipt", nil)
	if got := res.Header().Get("Deprecation"); got != "true" {
		t.Errorf("Deprecation %q", got)
	}
	if got := res.Header().Get("Sunset"); got != "Fri, 01 Jan 2027 00:00:00 GMT" {
		t.Errorf("Sunset %q", got)
	}
	if got := res.Header().Get("Link"); got != `</shop/tabs/a%20b/receipt>; rel="successor-version"` {
		t.Errorf("Link %q", got)
	}
	// A public alias that is not deprecated still names its successor.
	res = r.do("GET", api, "/shop/legacy/42", nil)
	if res.Header().Get("Deprecation") != "" || res.Header().Get("Sunset") != "" ||
		res.Header().Get("Link") != `</shop/tabs/42/receipt>; rel="successor-version"` {
		t.Errorf("public alias headers %v", res.Header())
	}
	// A cross-service rewrite names the target's public path, and an alternate
	// host's link names the canonical hostname.
	res = r.do("GET", api, "/shop/public/receipts/9", nil)
	if res.Header().Get("Link") != `</sales/receipts/9>; rel="successor-version"` || res.Header().Get("Deprecation") != "true" {
		t.Errorf("rewrite headers %v", res.Header())
	}
	res = r.do("GET", "shop.example.net", "/legacy/42", nil)
	if res.Code != http.StatusTeapot || res.Header().Get("Link") != `<https://api.example.net/shop/tabs/42/receipt>; rel="successor-version"` {
		t.Errorf("alternate host %d %v", res.Code, res.Header())
	}
	// A canonical operation carries none of them.
	res = r.do("GET", api, "/shop/tabs/42/receipt", nil)
	if res.Header().Get("Link") != "" || res.Header().Get("Deprecation") != "" {
		t.Errorf("canonical headers %v", res.Header())
	}

	hits := map[string]uint64{}
	for _, metric := range r.h.g.aliasHits.list(r.h.active.Load()) {
		hits[metric.Service+" "+metric.Method+" "+metric.Path] = metric.Hits
	}
	want := map[string]uint64{
		"shop GET /shop/public/tabs/{tabId}/receipt": 1,
		"shop GET /shop/legacy/{tabId}":              2,
		"shop GET /shop/public/receipts/{tabId}":     1,
		"shop GET /shop/old/items/{id}":              0,
		"shop OPTIONS /shop/old/items/{id}":          0,
		"shop OPTIONS /shop/public/receipts/{tabId}": 0,
		"shop POST /shop/public/items/{id}":          0,
		"shop OPTIONS /shop/public/items/{id}":       0,
	}
	if !equalMaps(hits, want) {
		t.Errorf("hits %v, want %v", hits, want)
	}
	// The counts survive a new snapshot, and /metrics lists them.
	r.h.rec.gateway = r.h.g.withBindings(r.h.g.bindings, "next", r.h.g.bindingsLoadedAt)
	r.h.apply(aliasRegs()...)
	body, _ := json.Marshal(metrics{Aliases: r.h.rec.gateway.aliasHits.list(r.h.active.Load())})
	if !strings.Contains(string(body), `{"service":"shop","method":"GET","path":"/shop/legacy/{tabId}","hits":2}`) {
		t.Errorf("metrics %s", body)
	}
}

func equalMaps[V comparable](a, b map[string]V) bool {
	if len(a) != len(b) {
		return false
	}
	for key, value := range a {
		if other, ok := b[key]; !ok || other != value {
			return false
		}
	}
	return true
}

func TestUnlistedAliasesStayOutOfTheDocument(t *testing.T) {
	bindings := isolationBindings("shop", "sales")
	compiled, err := compileStrict(aliasRegs(), bindings)
	if err != nil {
		t.Fatal(err)
	}
	documented := documentedPaths(t, compiled)
	for _, path := range []string{"GET /shop/legacy/{tabId}", "GET /shop/old/items/{id}", "OPTIONS /shop/old/items/{id}", "GET /shop/tabs/{tabId}/receipt"} {
		if !slices.Contains(documented, path) {
			t.Errorf("%s is not documented: %v", path, documented)
		}
	}
	for _, path := range []string{"GET /shop/public/tabs/{tabId}/receipt", "POST /shop/public/items/{id}", "GET /shop/public/receipts/{tabId}", "OPTIONS /shop/public/receipts/{tabId}", "GET /shop/public/secret/{id}"} {
		if slices.Contains(documented, path) {
			t.Errorf("unlisted %s is documented", path)
		}
	}
	// A public alias has no operationId of its own, and the extension is
	// never published.
	var document struct {
		Paths map[string]map[string]map[string]any `json:"paths"`
	}
	if err := yaml.Unmarshal(compiled.specYAML, &document); err != nil {
		t.Fatal(err)
	}
	if _, ok := document.Paths["/shop/legacy/{tabId}"]["get"]["operationId"]; ok {
		t.Error("an alias published the target's operationId")
	}
	if id := document.Paths["/shop/tabs/{tabId}/receipt"]["get"]["operationId"]; id != "getReceipt" {
		t.Errorf("canonical operationId %v", id)
	}
	if strings.Contains(string(compiled.specYAML), aliasesExtension) {
		t.Error("x-darban-aliases was published")
	}
	// Routing does not depend on visibility.
	var routed []string
	for _, route := range compiled.routes {
		routed = append(routed, route.key.method+" "+route.key.path)
	}
	for _, path := range []string{"GET /shop/public/tabs/{tabId}/receipt", "POST /shop/public/items/{id}", "OPTIONS /shop/public/items/{id}",
		"GET /shop/public/receipts/{tabId}", "OPTIONS /shop/public/receipts/{tabId}", "GET /shop/legacy/{tabId}"} {
		if !slices.Contains(routed, path) {
			t.Errorf("%s is not routed: %v", path, routed)
		}
	}
	if slices.Contains(routed, "OPTIONS /shop/legacy/{tabId}") {
		t.Error("an alias whose target has no OPTIONS operation got one")
	}
}

func TestAliasValidation(t *testing.T) {
	bindings := isolationBindings("shop", "sales")
	operation := func(path, extra string) string {
		return "  " + path + ":\n    get:\n      operationId: op" + strings.NewReplacer("/", "", "{", "", "}", "").Replace(path) +
			"\n      security: []\n      x-darban-policy: anonymous\n" + extra + "      responses: {'200': {description: OK}}\n"
	}
	contract := func(extra string, more ...string) string {
		return "openapi: 3.1.0\npaths:\n" + operation("/items/{id}", extra) + strings.Join(more, "")
	}
	for name, test := range map[string]struct{ openAPI, rewrites, want string }{
		"parameter names":          {contract("      x-darban-aliases: [{path: '/old/{itemId}'}]\n"), "[]", "parameter names"},
		"missing parameter":        {contract("      x-darban-aliases: [{path: '/old/x'}]\n"), "[]", "parameter names"},
		"in-segment template":      {contract("      x-darban-aliases: [{path: '/old/x{id}'}]\n"), "[]", "operation path"},
		"dot segment":              {contract("      x-darban-aliases: [{path: '/old/../{id}'}]\n"), "[]", "operation path"},
		"unknown key":              {contract("      x-darban-aliases: [{path: '/old/{id}', hidden: true}]\n"), "[]", "unknown field"},
		"not a list":               {contract("      x-darban-aliases: {path: '/old/{id}'}\n"), "[]", "must be a list"},
		"internal visibility":      {contract("      x-darban-aliases: [{path: '/old/{id}', visibility: internal}]\n"), "[]", "public or unlisted"},
		"bad sunset":               {contract("      x-darban-aliases: [{path: '/old/{id}', sunset: tomorrow}]\n"), "[]", "HTTP-date"},
		"wrong deprecated type":    {contract("      x-darban-aliases: [{path: '/old/{id}', deprecated: 'yes'}]\n"), "[]", "deprecated"},
		"same shape as operation":  {contract("      x-darban-aliases: [{path: '/other/{id}'}]\n", operation("/other/{y}", "")), "[]", "same path shape"},
		"same path as operation":   {contract("      x-darban-aliases: [{path: '/other/{id}'}]\n", operation("/other/{id}", "")), "[]", "same path shape"},
		"same shape as alias":      {contract("      x-darban-aliases: [{path: '/old/{id}'}]\n"), `[{from: {method: GET, path: '/shop/old/{x}'}, to: {serviceName: sales, path: '/items/{x}'}}]`, "same path shape"},
		"same shape twice":         {contract("      x-darban-aliases: [{path: '/old/{id}'}, {path: '/old/{id}'}]\n"), "[]", "duplicate alias"},
		"same shape as extra":      {contract("      x-darban-aliases: [{path: '/health/{id}'}]\n"), "[]", "same path shape"},
		"rewrite parameter names":  {contract(""), `[{from: {method: GET, path: '/shop/old/{x}'}, to: {serviceName: shop, path: '/items/{id}'}}]`, "same parameter names"},
		"rewrite visibility":       {contract(""), `[{from: {method: GET, path: '/shop/old/{id}'}, to: {serviceName: shop, path: '/items/{id}'}, visibility: internal}]`, "public or unlisted"},
		"rewrite sunset":           {contract(""), `[{from: {method: GET, path: '/shop/old/{id}'}, to: {serviceName: shop, path: '/items/{id}'}, sunset: '2027-13-01'}]`, "HTTP-date"},
		"rewrite unknown key":      {contract(""), `[{from: {method: GET, path: '/shop/old/{id}'}, to: {serviceName: shop, path: '/items/{id}'}, hidden: true}]`, "rewrites list"},
		"rewrite method":           {contract(""), `[{from: {method: get, path: '/shop/old/{id}'}, to: {serviceName: shop, path: '/items/{id}'}}]`, "method must be"},
		"rewrite outside prefix":   {contract(""), `[{from: {method: GET, path: '/sales/old/{id}'}, to: {serviceName: shop, path: '/items/{id}'}}]`, "outside"},
		"rewrite shape of another": {contract(""), `[{from: {method: GET, path: '/shop/items/{x}'}, to: {serviceName: sales, path: '/items/{x}'}}]`, "same path shape"},
	} {
		shop := bindings.Services["shop"]
		shop.ExtraRoutes = []extraRoute{{Method: "GET", Path: "/health/{x}", Auth: extraAuthNone}}
		bindings.Services["shop"] = shop
		_, report := compile([]registration{{serviceName: "shop", openAPI: test.openAPI, rewrites: test.rewrites}}, bindings, nil)
		if rejection := report.services["shop"].rejection; !strings.Contains(rejection, test.want) || rejection == "" {
			t.Errorf("%s: rejection %q, want %q", name, rejection, test.want)
		}
	}
	// A rewrite at exactly the path of its own operation replaces it, and an
	// HTTP-date or a YAML timestamp is a valid sunset.
	for _, rewrites := range []string{
		`[{from: {method: GET, path: '/shop/items/{id}'}, to: {serviceName: sales, path: '/items/{id}'}, sunset: 2027-01-01T00:00:00Z}]`,
		`[{from: {method: GET, path: '/shop/items/{id}'}, to: {serviceName: sales, path: '/items/{id}'}, sunset: 'Fri, 01 Jan 2027 00:00:00 GMT'}]`,
	} {
		regs := []registration{{serviceName: "shop", openAPI: contract(""), rewrites: rewrites}, contractFor("sales", "/items/{id}", "salesItem")}
		compiled, report := compile(regs, bindings, nil)
		if rejection := report.services["shop"].rejection; rejection != "" || len(report.services["shop"].warnings) != 0 {
			t.Fatalf("override rejected: %q %v", rejection, report.services["shop"].warnings)
		}
		index := slices.IndexFunc(compiled.routes, func(c compiledOperation) bool { return c.key.path == "/shop/items/{id}" })
		if index < 0 || compiled.routes[index].service != "sales" || compiled.routes[index].alias.sunset.Format(http.TimeFormat) != "Fri, 01 Jan 2027 00:00:00 GMT" {
			t.Fatalf("override routes %+v", compiled.routes)
		}
	}
}

func TestAliasesOfUnselectedOperationsAreRefused(t *testing.T) {
	bindings := isolationBindings("shop")
	shop := bindings.Services["shop"]
	shop.Operations = []operationSelection{{Method: "get", Path: "/items/{id}"}}
	bindings.Services["shop"] = shop
	contract := "openapi: 3.1.0\npaths:\n" + anonymousOperation("get", "/items/{id}", "getItem") +
		"  /other/{id}:\n    get:\n      operationId: other\n      security: []\n      x-darban-policy: anonymous\n" +
		"      x-darban-aliases: [{path: '/old/{id}'}]\n      responses: {'200': {description: OK}}\n"
	compiled, err := compileStrict([]registration{{serviceName: "shop", openAPI: contract, rewrites: "[]"}}, bindings)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(compiled.passthrough, operationKey{"GET", "/shop/old/{id}"}) {
		t.Errorf("unselected alias not refused: %v %v", compiled.passthrough, routePaths(compiled))
	}
}

func TestAliasPreflightsLikeItsTarget(t *testing.T) {
	preflight := http.Header{"Origin": {"https://app.example.net"}, "Access-Control-Request-Method": {"GET"}}
	for _, test := range []struct {
		name          string
		origins       []string
		shop, sales   serviceBinding
		alias, target string
		code          int
		sent, allowed string
	}{
		// Gateway CORS: the gateway answers for a protected target.
		{"gateway shop", []string{"https://app.example.net"}, serviceBinding{}, serviceBinding{},
			"/shop/legacy/1", "/shop/tabs/1/receipt", http.StatusNoContent, "", "GET"},
		{"gateway sales", []string{"https://app.example.net"}, serviceBinding{}, serviceBinding{},
			"/shop/public/receipts/1", "/sales/receipts/1", http.StatusNoContent, "", "GET"},
		// Without browserOrigins an OPTIONS operation is served as itself;
		// the derived OPTIONS alias reaches the target's.
		{"options sales", nil, serviceBinding{}, serviceBinding{},
			"/shop/public/receipts/1", "/sales/receipts/1", http.StatusTeapot, "sales OPTIONS /receipts/1", ""},
		{"no options", nil, serviceBinding{}, serviceBinding{},
			"/shop/legacy/1", "/shop/tabs/1/receipt", http.StatusNotFound, "", ""},
		// backendCORS on the target: its backend answers, at the target path.
		{"backendCORS sales", []string{"https://app.example.net"}, serviceBinding{}, serviceBinding{BackendCORS: true},
			"/shop/public/receipts/1", "/sales/receipts/1", http.StatusTeapot, "sales OPTIONS /receipts/1", ""},
		{"backendCORS shop", nil, serviceBinding{BackendCORS: true}, serviceBinding{},
			"/shop/legacy/1", "/shop/tabs/1/receipt", http.StatusTeapot, "shop OPTIONS /tabs/1/receipt", ""},
		// backendCORS on the owner only: the target's mode applies.
		{"owner backendCORS", []string{"https://app.example.net"}, serviceBinding{BackendCORS: true}, serviceBinding{},
			"/shop/public/receipts/1", "/sales/receipts/1", http.StatusNoContent, "", "GET"},
	} {
		r := newAliasRig(t, test.origins, test.shop, test.sales, aliasRegs()...)
		got := r.do("OPTIONS", api, test.alias, preflight)
		sent := r.sent()
		if got.Code != test.code || sent != test.sent || got.Header().Get("Access-Control-Allow-Methods") != test.allowed {
			t.Errorf("%s: alias preflight %d %q %v", test.name, got.Code, sent, got.Header())
		}
		// Exactly like the target, which the alias forwards to.
		want := r.do("OPTIONS", api, test.target, preflight)
		for _, header := range []string{"Access-Control-Allow-Origin", "Access-Control-Allow-Methods", "Access-Control-Allow-Credentials"} {
			if want.Header().Get(header) != got.Header().Get(header) {
				t.Errorf("%s: %s %q, target %q", test.name, header, got.Header().Get(header), want.Header().Get(header))
			}
		}
		if want.Code != got.Code || r.sent() != sent {
			t.Errorf("%s: target preflight %d %q, alias %d %q", test.name, want.Code, r.sent(), got.Code, sent)
		}
	}
}

// A derived OPTIONS alias answers preflights only for the alias it follows:
// a preflight for another method on the path is decided by that method's
// own route, as without the alias.
func TestDerivedOptionsOnlyPreflightsItsAlias(t *testing.T) {
	const shop = `openapi: 3.1.0
paths:
  /widgets/one:
    get:
      operationId: getWidget
      security: [{account: []}]
      responses: {'200': {description: OK}}
    post:
      operationId: postWidget
      security: [{account: []}]
      responses: {'200': {description: OK}}
components:
  securitySchemes:
    account: {type: http, scheme: bearer}
`
	const sales = `openapi: 3.1.0
paths:
  /widgets/one:
    get:
      operationId: salesWidget
      security: [{account: []}]
      responses: {'200': {description: OK}}
    options:
      operationId: salesWidgetOptions
      security: []
      x-darban-policy: anonymous
      responses: {'204': {description: OK}}
components:
  securitySchemes:
    account: {type: http, scheme: bearer}
`
	regs := []registration{
		{serviceName: "shop", openAPI: shop, rewrites: `[{from: {method: GET, path: /shop/widgets/one}, to: {serviceName: sales, path: /widgets/one}}]`},
		{serviceName: "sales", openAPI: sales, rewrites: "[]"},
	}
	preflight := func(method string) http.Header {
		return http.Header{"Origin": {"https://app.example.net"}, "Access-Control-Request-Method": {method}}
	}
	for _, test := range []struct {
		name          string
		origins       []string
		shop          serviceBinding
		code          int
		sent, allowed string
	}{
		{"gateway CORS", []string{"https://app.example.net"}, serviceBinding{}, http.StatusNoContent, "", "POST"},
		{"shop backendCORS", nil, serviceBinding{BackendCORS: true}, http.StatusTeapot, "shop OPTIONS /widgets/one", ""},
		{"no origins", nil, serviceBinding{}, http.StatusNotFound, "", ""},
	} {
		r := newAliasRig(t, test.origins, test.shop, serviceBinding{BackendCORS: true}, regs...)
		res := r.do("OPTIONS", api, "/shop/widgets/one", preflight("POST"))
		if res.Code != test.code || r.sent() != test.sent || res.Header().Get("Access-Control-Allow-Methods") != test.allowed {
			t.Errorf("%s: POST preflight %d %q %v", test.name, res.Code, r.sent(), res.Header())
		}
		// The GET alias's own preflight still reaches its target.
		if res := r.do("OPTIONS", api, "/shop/widgets/one", preflight("GET")); res.Code != http.StatusTeapot || r.sent() != "sales OPTIONS /widgets/one" {
			t.Errorf("%s: GET preflight %d %q", test.name, res.Code, r.sent())
		}
	}
}

func TestHiddenPropertiesAreNotPublished(t *testing.T) {
	const contract = `openapi: 3.1.0
paths:
  /items:
    post:
      operationId: createItem
      security: []
      x-darban-policy: anonymous
      requestBody:
        content:
          application/json:
            schema:
              type: object
              required: [name, secret, internalRef]
              properties:
                name: {type: string, x-darban-visibility: public}
                secret: {type: string, x-darban-visibility: internal}
                internalRef: {$ref: '#/components/schemas/Internal'}
                nested:
                  type: object
                  required: [deep, kept]
                  properties:
                    deep: {type: string, x-darban-visibility: unlisted}
                    kept: {type: string}
      responses:
        '200':
          description: OK
          content:
            application/json:
              schema: {$ref: '#/components/schemas/Item'}
components:
  schemas:
    Item:
      type: object
      required: [id, token]
      x-darban-visibility: public
      properties:
        id: {type: string}
        token: {type: string, x-darban-visibility: unlisted}
        internal: {$ref: '#/components/schemas/Internal'}
        properties: {type: string, description: a property named properties}
    Internal:
      type: object
      x-darban-visibility: internal
      properties:
        x: {type: string}
`
	compiled, _ := compose(t, docsBindings("shop"), registration{serviceName: "shop", rewrites: "[]", openAPI: contract})
	text := string(compiled.specJSON)
	for _, absent := range []string{visibilityExtension, `"secret"`, `"token"`, `"deep"`, `"internalRef"`, `"shop.Internal"`, `"internal"`} {
		if strings.Contains(text, absent) {
			t.Errorf("%s is published:\n%s", absent, text)
		}
	}
	var published struct {
		Paths map[string]map[string]struct {
			RequestBody struct {
				Content map[string]struct {
					Schema map[string]any `json:"schema"`
				} `json:"content"`
			} `json:"requestBody"`
		} `json:"paths"`
		Components struct {
			Schemas map[string]map[string]any `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(compiled.specJSON, &published); err != nil {
		t.Fatal(err)
	}
	schema := published.Paths["/shop/items"]["post"].RequestBody.Content["application/json"].Schema
	if required := schema["required"]; !jsonEqual(required, []any{"name"}) {
		t.Errorf("required %v", required)
	}
	if keys := mapKeys(schema["properties"].(map[string]any)); !sameElements(keys, []string{"name", "nested"}) {
		t.Errorf("properties %v", keys)
	}
	nested := schema["properties"].(map[string]any)["nested"].(map[string]any)
	if !jsonEqual(nested["required"], []any{"kept"}) || !sameElements(mapKeys(nested["properties"].(map[string]any)), []string{"kept"}) {
		t.Errorf("nested %v", nested)
	}
	if _, imported := published.Components.Schemas["shop.Internal"]; imported {
		t.Error("a schema only hidden properties reference was imported")
	}
	item := published.Components.Schemas["shop.Item"]
	if !jsonEqual(item["required"], []any{"id"}) || !sameElements(mapKeys(item["properties"].(map[string]any)), []string{"id", "properties"}) {
		t.Errorf("Item %v", item)
	}

	// An invalid marker is rejected, as on operations.
	bad := strings.Replace(contract, "x-darban-visibility: unlisted}", "x-darban-visibility: secret}", 1)
	if _, report := compile([]registration{{serviceName: "shop", rewrites: "[]", openAPI: bad}}, docsBindings("shop"), nil); !strings.Contains(report.services["shop"].rejection, visibilityExtension) {
		t.Errorf("invalid marker: %q", report.services["shop"].rejection)
	}
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

func TestReportListsAliases(t *testing.T) {
	var out bytes.Buffer
	ok, err := writeReport(&out, aliasRegs(), isolationBindings("shop", "sales"))
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v\n%s", ok, err, out.String())
	}
	for _, line := range []string{
		"ALIAS GET /shop/legacy/{tabId} shop -> GET /shop/tabs/{tabId}/receipt (public) documented=yes => proxy auth=authz",
		"ALIAS GET /shop/public/tabs/{tabId}/receipt shop -> GET /shop/tabs/{tabId}/receipt (unlisted, deprecated, sunset=2027-01-01T00:00:00Z) documented=no => proxy auth=authz",
		"ALIAS GET /shop/public/receipts/{tabId} shop -> GET /sales/receipts/{tabId} (rewrite, unlisted, deprecated) documented=no => proxy auth=authz",
		"ALIAS OPTIONS /shop/public/receipts/{tabId} shop -> OPTIONS /sales/receipts/{tabId} (rewrite, derived, unlisted, deprecated) documented=no => proxy auth=none",
		"ALIAS GET /shop/public/secret/{id} shop -> GET /shop/secret/{id} (unlisted) documented=no => 404 internal",
	} {
		if !strings.Contains(out.String(), line+"\n") {
			t.Errorf("missing %q in\n%s", line, out.String())
		}
	}
	if !strings.Contains(out.String(), " aliases=9 aliases-deprecated=3 aliases-public=3 aliases-unlisted=6 ") {
		t.Errorf("summary: %s", out.String())
	}

	// An alias of an unselected operation is listed, refused like it.
	bindings := isolationBindings("shop", "sales")
	shop := bindings.Services["shop"]
	shop.Operations = []operationSelection{{Method: "get", Path: "/items/{id}"}}
	bindings.Services["shop"] = shop
	out.Reset()
	if _, err := writeReport(&out, []registration{{serviceName: "shop", openAPI: shopAliasContract, rewrites: "[]"}}, bindings); err != nil {
		t.Fatal(err)
	}
	if line := "ALIAS GET /shop/legacy/{tabId} shop -> GET /shop/tabs/{tabId}/receipt (public) documented=no => 404 unselected\n"; !strings.Contains(out.String(), line) {
		t.Errorf("missing %q in\n%s", line, out.String())
	}
}

func TestCheckContract(t *testing.T) {
	dir := t.TempDir()
	bindingsPath := writeTestFile(t, dir, "bindings.json", `{"hostname": "api.example.net", "contractAPIGroup": "darban.zyno.io",
		"authz": "http://authz.zyno.svc.cluster.local:80", "authorization": {"path": "/authz"}}`)
	bindings, err := loadBindings(bindingsPath, false)
	if err != nil {
		t.Fatal(err)
	}
	list := map[string]any{"items": []any{
		gzipContract(t, "sales", "http://sales.zyno.svc.cluster.local", salesAliasContract),
		gzipContract(t, "shop", "http://shop.zyno.svc.cluster.local", strings.ReplaceAll(shopAliasContract, "x-darban-aliases", "x-other")),
	}}
	for _, item := range list["items"].([]any) {
		item.(map[string]any)["metadata"].(map[string]any)["namespace"] = "zyno"
	}
	raw, _ := json.Marshal(list)
	contractsPath := writeTestFile(t, dir, "contracts.json", string(raw))
	// The alias of the internal operation is denied, which fails the check.
	clean := strings.Replace(shopAliasContract, "      x-darban-aliases: [{path: '/public/secret/{id}'}]\n", "", 1)
	openAPIPath := writeTestFile(t, dir, "shop.yaml", clean)
	internalPath := writeTestFile(t, dir, "internal.yaml", shopAliasContract)
	rewritesPath := writeTestFile(t, dir, "rewrites.yaml", shopRewrites)

	var out bytes.Buffer
	check := contractCheck{openAPIPath: openAPIPath, service: "shop", contractsPath: contractsPath, rewritesPath: rewritesPath}
	if err := check.run(&out, bindings); err != nil || !strings.HasPrefix(out.String(), "contract shop ok: ") || !strings.Contains(out.String(), "aliases=8") {
		t.Fatalf("check: %v %s", err, out.String())
	}
	// A new service names its upstream.
	check = contractCheck{openAPIPath: openAPIPath, service: "shop", upstream: "http://shop.zyno.svc"}
	if err := check.run(new(bytes.Buffer), bindings); err != nil {
		t.Fatalf("new service: %v", err)
	}
	for name, test := range map[string]struct {
		check contractCheck
		want  string
	}{
		"bad alias": {contractCheck{openAPIPath: writeTestFile(t, dir, "bad.yaml", strings.Replace(shopAliasContract, "/legacy/{tabId}", "/legacy/{id}", 1)),
			service: "shop", contractsPath: contractsPath}, "parameter names"},
		"collision with the live sales prefix": {contractCheck{openAPIPath: openAPIPath, service: "shop", contractsPath: contractsPath, prefix: "/sales"},
			"prefix /sales"},
		// The rewrite target is not in the list, so the alias would be denied.
		"denied alias": {contractCheck{openAPIPath: openAPIPath, service: "shop", rewritesPath: rewritesPath, upstream: "http://shop.zyno.svc"},
			"no serving contract"},
		"no upstream":    {contractCheck{openAPIPath: openAPIPath, service: "shop"}, "upstream"},
		"internal alias": {contractCheck{openAPIPath: internalPath, service: "shop", contractsPath: contractsPath}, "alias GET /shop/public/secret/{id} is denied"},
		"missing file":   {contractCheck{openAPIPath: filepath.Join(dir, "none.yaml"), service: "shop"}, "no such file"},
	} {
		if err := test.check.run(new(bytes.Buffer), bindings); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v, want %q", name, err, test.want)
		}
	}
}

// An alias parameter must not reach a route of the target other than the
// alias's own target: a literal sibling, an internal or unselected
// operation, a pattern operation or an extra route.
func TestAliasParametersReachOnlyTheirTarget(t *testing.T) {
	const shop = `openapi: 3.1.0
paths:
  /items/{id}:
    get:
      operationId: getItem
      security: []
      x-darban-policy: anonymous
      x-darban-aliases: [{path: '/old/{id}'}]
      responses: {'200': {description: OK}}
  /items/admin:
    get:
      operationId: itemAdmin
      security: [{account: []}]
      responses: {'200': {description: OK}}
  /items/secret:
    get:
      x-darban-visibility: internal
  /items/unselected:
    get:
      operationId: unselected
      security: []
      x-darban-policy: anonymous
      responses: {'200': {description: OK}}
  /items/{id}:batch:
    get:
      x-darban-visibility: internal
components:
  securitySchemes:
    account: {type: http, scheme: bearer}
`
	const sales = `openapi: 3.1.0
paths:
  /receipts/{tabId}:
    get:
      operationId: receipt
      security: []
      x-darban-policy: anonymous
      responses: {'200': {description: OK}}
  /receipts/internal:
    get:
      x-darban-visibility: internal
components:
  securitySchemes:
    account: {type: http, scheme: bearer}
`
	selection := []operationSelection{{Method: "get", Path: "/items/{id}"}, {Method: "get", Path: "/items/admin"}}
	r := newAliasRig(t, nil, serviceBinding{Operations: selection, ExtraRoutes: []extraRoute{{Method: "GET", Path: "/items/health", Auth: extraAuthNone}}},
		serviceBinding{},
		registration{serviceName: "shop", openAPI: shop, rewrites: `[{from: {method: GET, path: '/shop/x/{tabId}'}, to: {serviceName: sales, path: '/receipts/{tabId}'}}]`},
		registration{serviceName: "sales", openAPI: sales, rewrites: "[]"})
	for _, path := range []string{"/shop/old/admin", "/shop/old/secret", "/shop/old/unselected", "/shop/old/7:batch", "/shop/old/health", "/shop/x/internal"} {
		if res := r.do("GET", api, path, nil); res.Code != http.StatusNotFound || len(r.upstream) != 0 || r.authorized {
			t.Errorf("GET %s = %d %q authorized=%v", path, res.Code, r.sent(), r.authorized)
		}
	}
	for path, sent := range map[string]string{"/shop/old/7": "shop GET /items/7", "/shop/x/9": "sales GET /receipts/9"} {
		if res := r.do("GET", api, path, nil); res.Code != http.StatusTeapot || r.sent() != sent {
			t.Errorf("GET %s = %d %q", path, res.Code, r.sent())
		}
	}
}

// A derived OPTIONS alias is not made where another OPTIONS route, denial
// or unselected operation of the owner could match the alias's paths, so it
// never takes them from that route.
func TestDerivedOptionsKeepsOverlappingOptionsRoutes(t *testing.T) {
	const sales = `openapi: 3.1.0
paths:
  /widgets/one:
    get:
      operationId: salesWidget
      security: []
      x-darban-policy: anonymous
      responses: {'200': {description: OK}}
    options:
      operationId: salesWidgetOptions
      security: []
      x-darban-policy: anonymous
      responses: {'204': {description: OK}}
`
	for _, test := range []struct {
		name, options string
		code          int
		sent          string
		authorized    bool
	}{
		{"protected", "    options:\n      operationId: shopOptions\n      security: [{account: []}]\n      responses: {'204': {description: OK}}\n",
			http.StatusTeapot, "shop OPTIONS /widgets/one", true},
		{"internal", "    options:\n      x-darban-visibility: internal\n", http.StatusNotFound, "", false},
	} {
		shop := "openapi: 3.1.0\npaths:\n  /widgets/{x}:\n" + test.options +
			"components:\n  securitySchemes:\n    account: {type: http, scheme: bearer}\n"
		r := newAliasRig(t, nil, serviceBinding{}, serviceBinding{},
			registration{serviceName: "shop", openAPI: shop, rewrites: `[{from: {method: GET, path: /shop/widgets/one}, to: {serviceName: sales, path: /widgets/one}}]`},
			registration{serviceName: "sales", openAPI: sales, rewrites: "[]"})
		for _, headers := range []http.Header{nil, {"Origin": {"https://app.example.net"}, "Access-Control-Request-Method": {"POST"}}} {
			res := r.do("OPTIONS", api, "/shop/widgets/one", headers)
			if res.Code != test.code || r.sent() != test.sent || r.authorized != test.authorized {
				t.Errorf("%s %v: OPTIONS = %d %q authorized=%v", test.name, headers, res.Code, r.sent(), r.authorized)
			}
		}
		// The GET alias itself still serves.
		if res := r.do("GET", api, "/shop/widgets/one", nil); res.Code != http.StatusTeapot || r.sent() != "sales GET /widgets/one" {
			t.Errorf("%s: alias = %d %q", test.name, res.Code, r.sent())
		}
	}
}

// Hidden properties do not leak through sibling allOf parts, encodings,
// reference chains or wrappers, and a hidden schema in a published position
// rejects the contract.
func TestHiddenPropertiesFailClosed(t *testing.T) {
	contract := func(body, components string) string {
		return `openapi: 3.1.0
paths:
  /items:
    post:
      operationId: createItem
      security: []
      x-darban-policy: anonymous
      requestBody:
        content:
` + body + `      responses: {'200': {description: OK}}
components:
  schemas:
    Hidden: {type: string, x-darban-visibility: internal}
    Chain: {$ref: '#/components/schemas/Hidden'}
    Base:
      type: object
      required: [secret]
      properties: {secret: {type: string}}
` + components
	}
	published := func(t *testing.T, openAPI string) string {
		t.Helper()
		compiled, _ := compose(t, docsBindings("shop"), registration{serviceName: "shop", rewrites: "[]", openAPI: openAPI})
		return string(compiled.specJSON)
	}
	text := published(t, contract(`          multipart/form-data:
            schema:
              allOf:
                - type: object
                  properties:
                    secret: {type: string, x-darban-visibility: unlisted}
                    chained: {$ref: '#/components/schemas/Chain'}
                    wrapped: {allOf: [{$ref: '#/components/schemas/Hidden'}], description: wrapped}
                    name: {type: string}
                - required: [secret, chained, wrapped, name]
            encoding:
              secret: {contentType: text/plain}
              name: {contentType: text/plain}
`, ""))
	for _, absent := range []string{`"secret"`, `"chained"`, `"wrapped"`, `shop.Hidden`, `shop.Chain`, visibilityExtension} {
		if strings.Contains(text, absent) {
			t.Errorf("%s is published:\n%s", absent, text)
		}
	}
	if !strings.Contains(text, `"required":["name"]`) || !strings.Contains(text, `"encoding":{"name":`) {
		t.Errorf("required or encoding not kept for name:\n%s", text)
	}
	// An unlisted operation may use a hidden schema: it is not published.
	unlisted := strings.Replace(contract(`          application/json:
            schema: {$ref: '#/components/schemas/Hidden'}
`, ""), "      security: []\n", "      security: []\n      x-darban-visibility: unlisted\n", 1)
	published(t, unlisted)

	for name, test := range map[string]struct{ body, components, want string }{
		"items":                    {"          application/json:\n            schema: {type: array, items: {$ref: '#/components/schemas/Hidden'}}\n", "", "hides only a property"},
		"additionalProperties":     {"          application/json:\n            schema: {type: object, additionalProperties: {$ref: '#/components/schemas/Chain'}}\n", "", "hides only a property"},
		"body":                     {"          application/json:\n            schema: {$ref: '#/components/schemas/Hidden'}\n", "", "hides only a property"},
		"inline non-property":      {"          application/json:\n            schema: {type: array, items: {type: string, x-darban-visibility: unlisted}}\n", "", "hides only a property"},
		"discriminator mapping":    {"          application/json:\n            schema: {oneOf: [{$ref: '#/components/schemas/Pet'}], discriminator: {propertyName: kind, mapping: {h: '#/components/schemas/Hidden'}}}\n", "    Pet: {type: object, properties: {kind: {type: string}}}\n", "hides only a property"},
		"hidden discriminator":     {"          application/json:\n            schema: {$ref: '#/components/schemas/Pet'}\n", "    Pet:\n      type: object\n      discriminator: {propertyName: kind}\n      properties: {kind: {type: string, x-darban-visibility: internal}}\n", "refers to the hidden property \"kind\""},
		"referenced part requires": {"          application/json:\n            schema: {allOf: [{$ref: '#/components/schemas/Base'}, {properties: {secret: {type: string, x-darban-visibility: internal}}}]}\n", "", "a referenced schema refers to the hidden property \"secret\""},
	} {
		_, report := compile([]registration{{serviceName: "shop", rewrites: "[]", openAPI: contract(test.body, test.components)}}, docsBindings("shop"), nil)
		if rejection := report.services["shop"].rejection; !strings.Contains(rejection, test.want) {
			t.Errorf("%s: rejection %q, want %q", name, rejection, test.want)
		}
	}
}

// -check-contract answers as the gateway does: a disabled service's aliases
// are not denied, and an alias of an unselected operation is refused.
func TestCheckContractMatchesTheGateway(t *testing.T) {
	dir := t.TempDir()
	clean := strings.Replace(shopAliasContract, "      x-darban-aliases: [{path: '/public/secret/{id}'}]\n", "", 1)
	openAPIPath := writeTestFile(t, dir, "shop.yaml", clean)
	for name, test := range map[string]struct {
		shop string
		want string
	}{
		"disabled":   {`{"enabled": false}`, "aliases=0 (disabled: every request gets 503)"},
		"unselected": {`{"operations": [{"method": "get", "path": "/items/{id}"}]}`, "is refused: bindings.services.shop.operations leaves its operation out"},
	} {
		bindingsPath := writeTestFile(t, dir, name+".json", `{"hostname": "api.example.net", "contractAPIGroup": "darban.zyno.io",
			"authz": "http://authz.zyno.svc.cluster.local:80", "authorization": {"path": "/authz"}, "services": {"shop": `+test.shop+`}}`)
		bindings, err := loadBindings(bindingsPath, false)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err = contractCheck{openAPIPath: openAPIPath, service: "shop", upstream: "http://shop.zyno.svc"}.run(&out, bindings)
		if got := out.String() + fmt.Sprint(err); !strings.Contains(got, test.want) {
			t.Errorf("%s: %s", name, got)
		}
	}
}

// Hidden names leave every keyword that names properties, in every subschema
// of the same object at any depth, and a hidden value never leaves through
// an example or default.
func TestHiddenNamesLeaveEveryKeyword(t *testing.T) {
	contract := func(body, components string) string {
		return `openapi: 3.1.0
paths:
  /items:
    post:
      operationId: createItem
      security: []
      x-darban-policy: anonymous
      requestBody:
        content:
` + body + `      responses: {'200': {description: OK}}
components:
  schemas:
    Cat:
      type: object
      properties:
        kind: {type: string, x-darban-visibility: internal}
        secret: {type: string, x-darban-visibility: internal}
        name: {type: string}
` + components
	}
	compiled, _ := compose(t, docsBindings("shop"), registration{serviceName: "shop", rewrites: "[]", openAPI: contract(`          multipart/form-data:
            schema:
              type: object
              properties:
                secret: {type: string, x-darban-visibility: unlisted}
                name: {type: string}
              required: [secret, name]
              dependentRequired: {secret: [name], name: [secret]}
              dependentSchemas: {secret: {required: [name]}}
              propertyNames: {enum: [secret, name]}
              oneOf: [{required: [secret]}, {required: [name]}]
              anyOf: [{required: [secret]}]
              not: {required: [secret]}
              if: {required: [secret]}
              then: {required: [secret]}
              else: {required: [name]}
              allOf: [{allOf: [{required: [secret, name]}]}]
            encoding: {secret: {contentType: text/plain}, name: {contentType: text/plain}}
          application/x-www-form-urlencoded:
            schema: {oneOf: [{$ref: '#/components/schemas/Cat'}]}
            encoding: {kind: {contentType: text/plain}, name: {contentType: text/plain}}
`, "")})
	text := string(compiled.specJSON)
	for _, absent := range []string{`"secret"`, `"kind"`} {
		if strings.Contains(text, absent) {
			t.Errorf("%s is published:\n%s", absent, text)
		}
	}
	if !strings.Contains(text, `"dependentRequired":{"name":[]}`) || !strings.Contains(text, `"propertyNames":{"enum":["name"]}`) {
		t.Errorf("dependentRequired or propertyNames not kept for name:\n%s", text)
	}

	for name, test := range map[string]struct{ body, components, want string }{
		"schema example": {"          application/json:\n            schema: {$ref: '#/components/schemas/Box'}\n",
			"    Box: {type: object, properties: {cat: {$ref: '#/components/schemas/Cat'}}, example: {cat: {secret: s}}}\n", "the example of a schema with hidden properties"},
		"schema examples": {"          application/json:\n            schema: {type: object, properties: {secret: {type: string, x-darban-visibility: internal}}, examples: [{secret: s}]}\n", "",
			"the examples of a schema with hidden properties"},
		"schema default": {"          application/json:\n            schema: {type: object, properties: {secret: {type: string, x-darban-visibility: internal}}, default: {secret: s}}\n", "",
			"the default of a schema with hidden properties"},
		"media type example": {"          application/json:\n            schema: {$ref: '#/components/schemas/Cat'}\n            example: {secret: s}\n", "",
			"an example of a schema with hidden properties"},
		"discriminator through oneOf": {"          application/json:\n            schema: {oneOf: [{$ref: '#/components/schemas/Cat'}], discriminator: {propertyName: kind}}\n", "",
			`refers to the hidden property "kind"`},
		"referenced oneOf part": {"          application/json:\n            schema: {properties: {secret: {type: string, x-darban-visibility: internal}}, oneOf: [{$ref: '#/components/schemas/Needs'}]}\n",
			"    Needs: {required: [secret]}\n", `a referenced schema refers to the hidden property "secret"`},
	} {
		_, report := compile([]registration{{serviceName: "shop", rewrites: "[]", openAPI: contract(test.body, test.components)}}, docsBindings("shop"), nil)
		if rejection := report.services["shop"].rejection; !strings.Contains(rejection, test.want) {
			t.Errorf("%s: rejection %q, want %q", name, rejection, test.want)
		}
	}
}
