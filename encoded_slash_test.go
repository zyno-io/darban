package main

import (
	"net/http"
	"net/http/httptest"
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
		{"/shop/credentials/dhMm%2Bx7%2Fc%3D/wrapped-keys", "/credentials/dhMm%2Bx7%2Fc%3D/wrapped-keys"},
		{"/shop/credentials/dhMm%2bx7%2fc%3d/wrapped-keys", "/credentials/dhMm%2Bx7%2Fc%3D/wrapped-keys"},
		{"/shop/credentials/a%2F%2Fb/wrapped-keys", "/credentials/a%2F%2Fb/wrapped-keys"},
		{"/shop/credentials/%2Fab%2F/wrapped-keys", "/credentials/%2Fab%2F/wrapped-keys"},
		{"/shop/credentials/a%2Fb/wrapped-keys/", "/credentials/a%2Fb/wrapped-keys/"},
		{"/shop/credentials/a%2Fb", "/credentials/a%2Fb"},
		{"/shop/refs/a%2Fb", "/refs/a%2Fb"},
		{"/shop/a/p%2Fq/b/r", "/a/p%2Fq/b/r"},
	} {
		method := "GET"
		if strings.HasSuffix(test.target, "a%2Fb") && strings.Contains(test.target, "credentials") {
			method = "DELETE"
		}
		if res := r.do(method, "api.example.net", test.target, nil); res.Code != http.StatusTeapot || len(r.raw) != 1 || r.raw[0] != test.raw {
			t.Errorf("%s %s = %d raw %q, want %q", method, test.target, res.Code, r.raw, test.raw)
		}
	}
	// The decoded path still has the slash; the wire carries it encoded.
	r.do("GET", "api.example.net", "/shop/credentials/dhMm%2Bx7%2Fc%3D/wrapped-keys", nil)
	if len(r.esc) != 1 || !strings.HasPrefix(r.esc[0], "/credentials/dhMm+x7/c=/wrapped-keys|/credentials/dhMm%2Bx7%2Fc%3D/wrapped-keys") {
		t.Errorf("upstream saw %q", r.esc)
	}
	// A path without an encoded slash is sent as before.
	if res := r.do("GET", "api.example.net", "/shop/credentials/abc/wrapped-keys", nil); res.Code != http.StatusTeapot || r.raw[0] != "" {
		t.Errorf("plain flagged value = %d raw %q", res.Code, r.raw)
	}
	// Legacy (alternate) host routing.
	if res := r.do("GET", "shop.example.net", "/credentials/dhMm%2Bx7%2Fc%3D/wrapped-keys", nil); res.Code != http.StatusTeapot ||
		len(r.raw) != 1 || r.raw[0] != "/credentials/dhMm%2Bx7%2Fc%3D/wrapped-keys" {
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
