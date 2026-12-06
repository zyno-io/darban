package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const encodedSlashContract = `openapi: 3.1.0
paths:
  /credentials/{credentialId}/wrapped-keys:
    get:
      operationId: wrappedKeys
      security: []
      x-darban-policy: anonymous
      parameters:
        - {name: credentialId, in: path, required: true, schema: {type: string}, x-darban-allow-encoded-slash: true}
      responses: {'200': {description: OK}}
  /credentials/{credentialId}:
    parameters:
      - {name: credentialId, in: path, required: true, schema: {type: string}, x-darban-allow-encoded-slash: true}
    delete:
      operationId: deleteCredential
      security: []
      x-darban-policy: anonymous
      responses: {'200': {description: OK}}
  /plain/{id}/keys:
    get:
      operationId: plainKeys
      security: []
      x-darban-policy: anonymous
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}}
      responses: {'200': {description: OK}}
  /refs/{id}:
    get:
      operationId: refKeys
      security: []
      x-darban-policy: anonymous
      parameters:
        - $ref: '#/components/parameters/Id'
      responses: {'200': {description: OK}}
  /a/{x}/b/{y}:
    get:
      operationId: two
      security: []
      x-darban-policy: anonymous
      parameters:
        - {name: x, in: path, required: true, schema: {type: string}, x-darban-allow-encoded-slash: true}
        - {name: y, in: path, required: true, schema: {type: string}}
      responses: {'200': {description: OK}}
components:
  parameters:
    Id: {name: id, in: path, required: true, schema: {type: string}, x-darban-allow-encoded-slash: true}
`

type encodedSlashRig struct {
	*skipHarness
	raw []string
	esc []string
}

func newEncodedSlashRig(t *testing.T) *encodedSlashRig {
	r := &encodedSlashRig{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.raw = append(r.raw, req.URL.RawPath)
		r.esc = append(r.esc, req.URL.Path+"|"+req.RequestURI)
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(upstream.Close)
	bindings := upstreamBindings{
		Hostname: "api.example.net", BrowserOrigins: []string{"https://app.example.net"},
		Services: map[string]serviceBinding{"shop": {Prefix: "/shop", Origin: upstream.URL,
			AlternateHosts: []string{"shop.example.net"}, ExtraRoutes: []extraRoute{{Method: "GET", Path: "/files/*", Auth: "none"}}}},
	}
	r.skipHarness = newSkipHarness(t, bindings)
	contract := encodedSlashContract
	r.apply(registration{serviceName: "shop", rewrites: "[]", openAPI: contract})
	if status := r.status()["shop"]; status.Rejected {
		t.Fatalf("contract rejected: %+v", status.LastRejection)
	}
	return r
}

func (r *encodedSlashRig) do(method, host, target string, headers map[string]string) *httptest.ResponseRecorder {
	r.raw, r.esc = nil, nil
	req := httptest.NewRequest(method, target, nil)
	req.Host = host
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	res := httptest.NewRecorder()
	r.g.serve(r.active.Load(), res, req)
	return res
}

func TestEncodedSlashReachesUpstreamEncoded(t *testing.T) {
	r := newEncodedSlashRig(t)
	for _, test := range []struct{ target, raw string }{
		{"/shop/credentials/dhMm%2Bx7%2Fc%3D/wrapped-keys", "/credentials/dhMm+x7%2Fc=/wrapped-keys"},
		{"/shop/credentials/dhMm%2bx7%2fc%3d/wrapped-keys", "/credentials/dhMm+x7%2Fc=/wrapped-keys"},
		{"/shop/credentials/a%2F/wrapped-keys", "/credentials/a%2F/wrapped-keys"},
		{"/shop/credentials/a%252F/wrapped-keys", "/credentials/a%252F/wrapped-keys"},
		{"/shop/credentials/a%2F%2Fb/wrapped-keys", "/credentials/a%2F%2Fb/wrapped-keys"},
		{"/shop/credentials/%2Fab%2F/wrapped-keys", "/credentials/%2Fab%2F/wrapped-keys"},
		{"/shop/credentials/a%2Fb/wrapped-keys/", "/credentials/a%2Fb/wrapped-keys/"},
		{"/shop/credentials/a%2F/wrapped-keys/", "/credentials/a%2F/wrapped-keys/"},
		{"/shop/credentials/a%2Fb", "/credentials/a%2Fb"},
		{"/shop/refs/a%2Fb", "/refs/a%2Fb"},
		{"/shop/a/p%2Fq/b/r", "/a/p%2Fq/b/r"},
	} {
		method := "GET"
		if strings.HasSuffix(test.target, "a%2Fb") && strings.Contains(test.target, "credentials") {
			method = "DELETE"
		}
		res := r.do(method, "api.example.net", test.target, nil)
		if res.Code != http.StatusTeapot || len(r.esc) != 1 {
			t.Errorf("%s %s = %d upstream %q", method, test.target, res.Code, r.esc)
			continue
		}
		// What the upstream received on the wire, and its segment count.
		wire := strings.SplitN(r.esc[0], "|", 2)[1]
		if wire != test.raw || strings.Count(wire, "/") != strings.Count(test.raw, "/") {
			t.Errorf("%s %s sent %q, want %q", method, test.target, wire, test.raw)
		}
		if r.raw[0] != "" && (&url.URL{Path: strings.SplitN(r.esc[0], "|", 2)[0], RawPath: r.raw[0]}).EscapedPath() != r.raw[0] {
			t.Errorf("%s %s: RawPath %q is not an encoding of Path", method, test.target, r.raw[0])
		}
	}
	// The decoded path still has the slash; the wire carries it encoded.
	r.do("GET", "api.example.net", "/shop/credentials/dhMm%2Bx7%2Fc%3D/wrapped-keys", nil)
	if len(r.esc) != 1 || !strings.HasPrefix(r.esc[0], "/credentials/dhMm+x7/c=/wrapped-keys|/credentials/dhMm+x7%2Fc=/wrapped-keys") {
		t.Errorf("upstream saw %q", r.esc)
	}
	// A path without an encoded slash is sent as before.
	if res := r.do("GET", "api.example.net", "/shop/credentials/abc/wrapped-keys", nil); res.Code != http.StatusTeapot || r.raw[0] != "" {
		t.Errorf("plain flagged value = %d raw %q", res.Code, r.raw)
	}
	// Legacy (alternate) host routing.
	if res := r.do("GET", "shop.example.net", "/credentials/dhMm%2Bx7%2Fc%3D/wrapped-keys", nil); res.Code != http.StatusTeapot ||
		len(r.raw) != 1 || r.raw[0] != "/credentials/dhMm+x7%2Fc=/wrapped-keys" {
		t.Errorf("alternate host = %d raw %q", res.Code, r.raw)
	}
}

func TestEncodedSlashRefusedElsewhere(t *testing.T) {
	r := newEncodedSlashRig(t)
	for _, target := range []string{
		"/shop/plain/a%2Fb/keys",                       // unflagged parameter
		"/shop/plain/a%2fb/keys",                       // unflagged, lower case
		"/shop/a/p/b/q%2Fr",                            // the unflagged parameter of a flagged operation
		"/shop/files/a%2Fb",                            // wildcard of an extra route
		"/shop/files/a/b%2Fc",                          // wildcard
		"/shop/cred%2Fentials/x/wrapped-keys",          // literal segment
		"/shop/credentials/x/wrapped%2Fkeys",           // literal segment after the parameter
		"/shop%2Fcredentials/x/wrapped-keys",           // prefix
		"/shop/credentials/a%2F..%2Fb/wrapped-keys",    // dot-dot
		"/shop/credentials/a%2F.%2Fb/wrapped-keys",     // dot
		"/shop/credentials/%2F..%2F/wrapped-keys",      // dot-dot between slashes
		"/shop/credentials/%2F.%2F/wrapped-keys",       // dot between slashes
		"/shop/credentials/a%2F../wrapped-keys",        // raw dot segment
		"/shop/credentials/a%2F%2e%2e/wrapped-keys",    // encoded dots
		"/shop/credentials/a%5Cb/wrapped-keys",         // encoded backslash
		"/shop/credentials/a%2F%5Cb/wrapped-keys",      // both
		"/shop/credentials/a%2Fb//wrapped-keys",        // raw empty segment
		"/shop/credentials/a%2Fb/wrapped-keys/../x",    // dot segment elsewhere
		"/shop/credentials/a%2Fb%2Fc/wrapped-keys/%2e", // encoded dot elsewhere
		"/shop/credentials/a%2Fb/unknown",              // no such operation
	} {
		if res := r.do("GET", "api.example.net", target, nil); res.Code != http.StatusNotFound || len(r.raw) != 0 {
			t.Errorf("GET %s = %d upstream %q, want 404 with no upstream request", target, res.Code, r.raw)
		}
	}
	// A different method than the operation declares.
	if res := r.do("POST", "api.example.net", "/shop/credentials/a%2Fb/wrapped-keys", nil); res.Code != http.StatusNotFound {
		t.Errorf("POST = %d", res.Code)
	}
	// An alternate host refuses the same cases.
	if res := r.do("GET", "shop.example.net", "/plain/a%2Fb/keys", nil); res.Code != http.StatusNotFound {
		t.Errorf("alternate host unflagged = %d", res.Code)
	}
}

func TestEncodedSlashPreflight(t *testing.T) {
	r := newEncodedSlashRig(t)
	headers := map[string]string{"Origin": "https://app.example.net", "Access-Control-Request-Method": "GET"}
	res := r.do("OPTIONS", "api.example.net", "/shop/credentials/dhMm%2Bx7%2Fc%3D/wrapped-keys", headers)
	plain := r.do("OPTIONS", "api.example.net", "/shop/credentials/abc/wrapped-keys", headers)
	if res.Code != http.StatusNoContent || res.Header().Get("Access-Control-Allow-Origin") != "https://app.example.net" ||
		res.Code != plain.Code || res.Header().Get("Access-Control-Allow-Methods") != plain.Header().Get("Access-Control-Allow-Methods") {
		t.Errorf("preflight = %d %v, plain = %d %v", res.Code, res.Header(), plain.Code, plain.Header())
	}
	if len(r.raw) != 0 {
		t.Errorf("preflight reached the upstream: %q", r.raw)
	}
	// An unflagged parameter keeps its 404 without CORS headers.
	res = r.do("OPTIONS", "api.example.net", "/shop/plain/a%2Fb/keys", headers)
	if res.Code != http.StatusNotFound || res.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("unflagged preflight = %d %v", res.Code, res.Header())
	}
}

func TestEncodedSlashIsNotPublished(t *testing.T) {
	bindings := upstreamBindings{Hostname: "api.example.net", Services: map[string]serviceBinding{"shop": {Prefix: "/shop", Origin: "http://shop.example.svc.cluster.local"}}}
	contract := encodedSlashContract
	out, err := compileStrict([]registration{{serviceName: "shop", rewrites: "[]", openAPI: contract}}, bindings)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out.specYAML), "credentialId") || strings.Contains(string(out.specYAML), "encoded-slash") {
		t.Errorf("published document:\n%s", out.specYAML)
	}
	var flagged int
	for _, route := range out.routes {
		if len(route.encodedSlash) > 0 {
			flagged++
		}
	}
	if flagged != 4 {
		t.Errorf("%d routes carry the flag, want 4", flagged)
	}
}

func TestEncodedSlashContractValidation(t *testing.T) {
	bindings := upstreamBindings{Hostname: "api.example.net", Services: map[string]serviceBinding{"shop": {Prefix: "/shop", Origin: "http://shop.example.svc.cluster.local"}}}
	operation := func(path, parameter string) string {
		return "openapi: 3.1.0\npaths:\n  " + path + ":\n    get:\n      operationId: op\n      security: []\n      x-darban-policy: anonymous\n" +
			"      parameters:\n        - " + parameter + "\n      responses: {'200': {description: OK}}\n"
	}
	for name, test := range map[string]struct{ spec, want string }{
		"non-boolean": {operation("/c/{id}", "{name: id, in: path, required: true, schema: {type: string}, x-darban-allow-encoded-slash: 'yes'}"), "must be a boolean"},
		"query":       {operation("/c/{id}", "{name: id, in: query, schema: {type: string}, x-darban-allow-encoded-slash: true}"), "only on a path parameter"},
		"query false": {operation("/c/{id}", "{name: id, in: query, schema: {type: string}, x-darban-allow-encoded-slash: false}"), "only on a path parameter"},
		"wildcard":    {operation("/c/{id}", "{name: '*', in: path, required: true, schema: {type: string}, x-darban-allow-encoded-slash: true}"), "wildcard"},
		"not in path": {operation("/c/{id}", "{name: other, in: path, required: true, schema: {type: string}, x-darban-allow-encoded-slash: true}"), "no {other} segment"},
	} {
		if _, err := compileStrict([]registration{{serviceName: "shop", rewrites: "[]", openAPI: test.spec}}, bindings); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: error %v, want %q", name, err, test.want)
		}
	}
	// false is accepted and changes nothing.
	ok := operation("/c/{id}", "{name: id, in: path, required: true, schema: {type: string}, x-darban-allow-encoded-slash: false}")
	if out, err := compileStrict([]registration{{serviceName: "shop", rewrites: "[]", openAPI: ok}}, bindings); err != nil || len(out.routes[0].encodedSlash) != 0 {
		t.Errorf("false flag: %v %+v", err, out.routes)
	}
}

func TestCanonicalEncodedPath(t *testing.T) {
	for raw, want := range map[string]bool{
		"/a/b%2Fc/d":      true,
		"/a/%2F/d":        true,
		"/a/%2F%2F/d":     true,
		"/a/b%2F../d":     false,
		"/a/%2F.%2F/d":    false,
		"/a/b%2Fc/./d":    false,
		"/a/b%2Fc//d":     false,
		"/a/b%2Fc%5Cd":    false,
		"/a/b%2Fc/%2e%2e": false,
		"/a/b%2Fc/":       true,
	} {
		if got := canonicalEncodedPath(raw); got != want {
			t.Errorf("canonicalEncodedPath(%q) = %v, want %v", raw, got, want)
		}
	}
	// Without an encoded slash the strict check is unchanged.
	if canonicalPath("/a/b%2Fc", "/a/b/c") || !canonicalPath("/a/b%20c", "/a/b c") {
		t.Error("canonicalPath changed")
	}
}

// Flagged values without an encoded slash go out byte for byte as they would
// on an unflagged parameter.
func TestEncodedSlashFlaggedValueWithoutSlashIsUnchanged(t *testing.T) {
	r := newEncodedSlashRig(t)
	for _, test := range []struct{ value, wire string }{
		{"a+b=c;d", "a+b=c;d"}, {"a%2Bb%3Dc%3Bd", "a+b=c;d"}, {"a%20b", "a%20b"}, {"a%252Fb", "a%252Fb"},
		{"x~y.z_-", "x~y.z_-"}, {"%2A", "%2A"}, {"*", "%2A"}, {"a%2Fb+c;d%3D", "a%2Fb+c;d="},
	} {
		flagged := r.do("GET", "api.example.net", "/shop/credentials/"+test.value+"/wrapped-keys", nil)
		flaggedWire := strings.SplitN(r.esc[0], "|", 2)[1]
		plain := r.do("GET", "api.example.net", "/shop/plain/"+test.value+"/keys", nil)
		if test.wire != "a%2Fb+c;d=" && plain.Code == http.StatusTeapot {
			plainWire := strings.SplitN(r.esc[0], "|", 2)[1]
			if strings.Replace(plainWire, "/plain/", "/credentials/", 1) != strings.Replace(flaggedWire, "/wrapped-keys", "/keys", 1) &&
				strings.Replace(flaggedWire, "/wrapped-keys", "/keys", 1) != strings.Replace(plainWire, "/plain/", "/credentials/", 1) {
				t.Errorf("%q: flagged %q, unflagged %q", test.value, flaggedWire, plainWire)
			}
		}
		if flagged.Code != http.StatusTeapot || flaggedWire != "/credentials/"+test.wire+"/wrapped-keys" {
			t.Errorf("%q: %d wire %q, want %q", test.value, flagged.Code, flaggedWire, test.wire)
		}
	}
}

// A long-response path matches the escaped outbound path, where a flagged /
// is not a separator.
func TestLongResponsePathIgnoresFlaggedSlash(t *testing.T) {
	var used []string
	pick := func(name string) *http.Transport {
		return &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			used = append(used, name)
			return nil, errors.New("no dial")
		}}
	}
	rt := roundTripper{regular: pick("regular"), long: pick("long"), longPaths: []string{"/creds/exports/*"}}
	for _, test := range []struct{ path, raw, want string }{
		{"/creds/exports/x/keys", "", "long"},
		{"/creds/exports/x/keys", "/creds/exports/x/keys", "long"},
		{"/creds/exports/x/keys", "/creds/exports%2Fx/keys", "regular"},
	} {
		used = nil
		req := httptest.NewRequest("GET", "http://upstream.example/", nil)
		req.URL.Path, req.URL.RawPath = test.path, test.raw
		rt.RoundTrip(req)
		if len(used) != 1 || used[0] != test.want {
			t.Errorf("%q %q used %v, want %s", test.path, test.raw, used, test.want)
		}
	}
}

const securedContract = `openapi: 3.1.0
paths:
  /items:
    get: {operationId: items, security: [{bearer: []}], responses: {'200': {description: OK}}}
  /items/{id}:
    get:
      operationId: item
      security: [{bearer: []}]
      parameters: [{name: id, in: path, required: true, schema: {type: string}}]
      responses: {'200': {description: OK}}
  /a/{x}/b/{y}:
    get:
      operationId: two
      security: [{bearer: []}]
      parameters:
        - {name: x, in: path, required: true, schema: {type: string}, x-darban-allow-encoded-slash: true}
        - {name: y, in: path, required: true, schema: {type: string}}
      responses: {'200': {description: OK}}
  /a/x/admin/b:
    get: {operationId: admin, x-darban-visibility: internal, security: [{bearer: []}], responses: {'200': {description: OK}}}
  /creds/{id}/keys:
    get:
      operationId: keys
      security: [{bearer: []}]
      parameters: [{name: id, in: path, required: true, schema: {type: string}, x-darban-allow-encoded-slash: true}]
      responses: {'200': {description: OK}}
    options:
      operationId: keysOptions
      security: [{bearer: []}]
      parameters: [{name: id, in: path, required: true, schema: {type: string}}]
      responses: {'200': {description: OK}}
  /aliased/{id}:
    get:
      operationId: aliased
      security: [{bearer: []}]
      x-darban-aliases: [{path: '/old/{id}'}]
      parameters: [{name: id, in: path, required: true, schema: {type: string}, x-darban-allow-encoded-slash: true}]
      responses: {'200': {description: OK}}
  /hidden/{id}:
    get:
      operationId: hidden
      x-darban-visibility: internal
      security: [{bearer: []}]
      parameters: [{name: id, in: path, required: true, schema: {type: string}, x-darban-allow-encoded-slash: true}]
      responses: {'200': {description: OK}}
  /unselected/{id}:
    get:
      operationId: unselected
      security: [{bearer: []}]
      parameters: [{name: id, in: path, required: true, schema: {type: string}, x-darban-allow-encoded-slash: true}]
      responses: {'200': {description: OK}}
components:
  securitySchemes:
    bearer: {type: http, scheme: bearer}
`

const securedRewrites = `[{from: {method: GET, path: '/shop/rewritten/{id}'}, to: {serviceName: shop, path: '/aliased/{id}'}, visibility: public}]`

type securedRig struct {
	*skipHarness
	authz    []string
	upstream []string
}

func newSecuredRig(t *testing.T, backendCORS bool) *securedRig {
	r := &securedRig{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.upstream = append(r.upstream, req.Method+" "+req.RequestURI)
		w.WriteHeader(http.StatusTeapot)
	}))
	authz := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.authz = append(r.authz, req.Header.Get("X-Original-Method")+" "+req.Header.Get("X-Original-URI"))
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(upstream.Close)
	t.Cleanup(authz.Close)
	var selection []operationSelection
	for _, op := range []struct{ method, path string }{{"get", "/items"}, {"get", "/items/{id}"}, {"get", "/a/{x}/b/{y}"}, {"get", "/a/x/admin/b"},
		{"get", "/creds/{id}/keys"}, {"options", "/creds/{id}/keys"}, {"get", "/aliased/{id}"}, {"get", "/hidden/{id}"}} {
		selection = append(selection, operationSelection{Method: op.method, Path: op.path})
	}
	bindings := upstreamBindings{
		Hostname: "api.example.net", Authz: authz.URL, BrowserOrigins: []string{"https://app.example.net"},
		Authorization: authorizationConfig{Path: "/authz"},
		Services:      map[string]serviceBinding{"shop": {Prefix: "/shop", Origin: upstream.URL, BackendCORS: backendCORS, Operations: selection}},
	}
	r.skipHarness = newSkipHarness(t, bindings)
	r.apply(registration{serviceName: "shop", openAPI: securedContract, rewrites: securedRewrites})
	if status := r.status()["shop"]; status.Rejected {
		t.Fatalf("contract rejected: %+v", status.LastRejection)
	}
	return r
}

func (r *securedRig) do(method, target string, headers map[string]string) *httptest.ResponseRecorder {
	r.authz, r.upstream = nil, nil
	req := httptest.NewRequest(method, target, nil)
	req.Host = "api.example.net"
	req.Header.Set("Authorization", "Bearer caller")
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	res := httptest.NewRecorder()
	r.g.serve(r.active.Load(), res, req)
	return res
}

func TestEncodedSlashAuthorizedAndForwardedAsTheSameOperation(t *testing.T) {
	r := newSecuredRig(t, false)
	for _, test := range []struct{ target, sent string }{
		// A parameter whose value is *, last or not, is a value.
		{"/shop/items/*", "GET /items/%2A"},
		{"/shop/items/%2A", "GET /items/%2A"},
		{"/shop/a/x%2Fy/b/*", "GET /a/x%2Fy/b/%2A"},
		{"/shop/a/x%2Fy/b/%2A", "GET /a/x%2Fy/b/%2A"},
		{"/shop/a/x%2Fadmin/b/z", "GET /a/x%2Fadmin/b/z"},
		{"/shop/a/x%2F..;/b/z", "GET /a/x%2F..;/b/z"},
		{"/shop/a/x%2Fy/b/a%3Bb", "GET /a/x%2Fy/b/a;b"},
	} {
		res := r.do("GET", test.target, nil)
		if res.Code != http.StatusTeapot || len(r.upstream) != 1 || r.upstream[0] != test.sent || len(r.authz) != 1 || r.authz[0] != "GET "+test.target {
			t.Errorf("GET %s = %d upstream %q authz %q, want %q authorized once", test.target, res.Code, r.upstream, r.authz, test.sent)
		}
	}
	// An encoded slash in the unflagged parameter, or in a path that would
	// reach an internal operation, never gets through.
	for _, target := range []string{"/shop/a/x/b%2Fy", "/shop/a/x/admin%2Fb", "/shop/items/a%2Fb"} {
		if res := r.do("GET", target, nil); res.Code != http.StatusNotFound || len(r.upstream) != 0 || len(r.authz) != 0 {
			t.Errorf("GET %s = %d upstream %q authz %q", target, res.Code, r.upstream, r.authz)
		}
	}
}

func TestEncodedSlashRefusedForAliasesRewritesInternalAndUnselected(t *testing.T) {
	r := newSecuredRig(t, false)
	for _, target := range []string{
		"/shop/old/a%2Fb",         // alias of a flagged operation
		"/shop/rewritten/a%2Fb",   // rewrite to a flagged operation
		"/shop/hidden/a%2Fb",      // internal
		"/shop/unselected/a%2Fb",  // unselected
		"/shop/creds/a%2Fb/keys/", // trailing slash, OPTIONS-only parameter rules do not apply to GET
	} {
		want := http.StatusNotFound
		if strings.HasPrefix(target, "/shop/creds") {
			want = http.StatusTeapot
		}
		if res := r.do("GET", target, nil); res.Code != want || (want == http.StatusNotFound && (len(r.upstream) != 0 || len(r.authz) != 0)) {
			t.Errorf("GET %s = %d upstream %q authz %q, want %d", target, res.Code, r.upstream, r.authz, want)
		}
	}
	// Without an encoded slash the alias and the rewrite still work.
	for _, target := range []string{"/shop/old/ab", "/shop/rewritten/ab"} {
		if res := r.do("GET", target, nil); res.Code != http.StatusTeapot || len(r.upstream) != 1 || r.upstream[0] != "GET /aliased/ab" {
			t.Errorf("GET %s = %d %q", target, res.Code, r.upstream)
		}
	}
}

// On a backendCORS service a protected OPTIONS operation answers a preflight
// itself. An encoded slash its parameter does not allow must not make it look
// absent, which would send the preflight to the backend without authorization.
func TestEncodedSlashPreflightOnBackendCORSWithProtectedOptions(t *testing.T) {
	r := newSecuredRig(t, true)
	headers := map[string]string{"Origin": "https://app.example.net", "Access-Control-Request-Method": "GET"}
	if res := r.do("OPTIONS", "/shop/creds/a%2Fb/keys", headers); res.Code != http.StatusNotFound || len(r.upstream) != 0 || len(r.authz) != 0 {
		t.Errorf("preflight = %d upstream %q authz %q", res.Code, r.upstream, r.authz)
	}
	// Without an encoded slash the same preflight is the OPTIONS operation's.
	if res := r.do("OPTIONS", "/shop/creds/ab/keys", headers); res.Code != http.StatusTeapot || len(r.authz) != 1 {
		t.Errorf("plain preflight = %d upstream %q authz %q", res.Code, r.upstream, r.authz)
	}
	// The flagged GET itself is fine.
	if res := r.do("GET", "/shop/creds/a%2Fb/keys", nil); res.Code != http.StatusTeapot || r.upstream[0] != "GET /creds/a%2Fb/keys" {
		t.Errorf("GET = %d %q", res.Code, r.upstream)
	}
}
