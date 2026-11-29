package main

import (
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

type propertyOperation struct {
	method, path string
	// kind is selected, unselected (outside the operations selection),
	// internal, extra, or alias (an x-darban-aliases entry of a selected
	// operation at /al followed by its path).
	kind string
}

// tsfSelect emulates TSF routing: the method must match exactly, a literal
// segment beats a :param, which beats a trailing wildcard, an in-segment {x}
// is the literal :x, and the first segment where two candidates differ
// decides. An extra route's trailing /* is the wildcard, matching any rest of
// the path or none.
func tsfSelect(operations []propertyOperation, method, path string) (propertyOperation, bool) {
	request := strings.Split(strings.TrimPrefix(path, "/"), "/")
	var best []string
	var chosen propertyOperation
	found := false
	for _, operation := range operations {
		segments := strings.Split(strings.TrimPrefix(operation.path, "/"), "/")
		rest := segments[len(segments)-1] == "*"
		if rest {
			segments = segments[:len(segments)-1]
		}
		if operation.method != method || len(segments) > len(request) || !rest && len(segments) != len(request) {
			continue
		}
		ranks := make([]string, len(request))
		for i := len(segments); i < len(request); i++ {
			ranks[i] = "2"
		}
		matched := true
		for i, segment := range segments {
			if parameterSegment(segment) {
				ranks[i] = "1"
				matched = matched && request[i] != ""
				continue
			}
			literal := templateSegment.ReplaceAllStringFunc(segment, func(name string) string { return ":" + strings.Trim(name, "{}") })
			ranks[i] = "0"
			matched = matched && literal == request[i]
		}
		if matched && (!found || slices.Compare(ranks, best) < 0) {
			best, chosen, found = ranks, operation, true
		}
	}
	return chosen, found
}

// propertyRig serves the shop service, whose selected operations need the
// gateway's authorization and whose extra routes leave it to the backend. An
// authorizer call shows which policy served a request.
type propertyRig struct {
	h          *skipHarness
	sent       string
	authorized bool
}

func newPropertyRig(t *testing.T, selection []operationSelection, extras []extraRoute, openAPI string) *propertyRig {
	r := &propertyRig{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.sent = q.Method + " " + q.URL.Path
		w.WriteHeader(http.StatusTeapot)
	}))
	authz := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		r.authorized = true
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(upstream.Close)
	t.Cleanup(authz.Close)
	bindings := upstreamBindings{Hostname: "api.example.net", Authz: authz.URL,
		Services: map[string]serviceBinding{"shop": {Prefix: "/shop", Origin: upstream.URL, Operations: selection, ExtraRoutes: extras}}}
	r.h = newSkipHarness(t, bindings)
	r.h.apply(registration{serviceName: "shop", rewrites: "[]", openAPI: openAPI})
	return r
}

func (r *propertyRig) do(method, path string) (int, bool, string) {
	r.sent, r.authorized = "", false
	req := httptest.NewRequest(method, path, nil)
	req.Host = "api.example.net"
	req.Header.Set("Authorization", "Bearer caller")
	res := httptest.NewRecorder()
	r.h.g.serve(r.h.active.Load(), res, req)
	return res.Code, r.authorized, r.sent
}

// TestProxiedRequestsReachTheOperationTSFRuns generates route sets that mix
// selected, unselected and internal operations, with literal, parameter and
// overlapping in-segment segments at several depths and two methods. For each
// request Darban proxies, it checks that a TSF-style router runs an operation
// on the same authorization path: a selected one when the gateway authorized
// it, and an extra route when it did not. Unselected and internal operations,
// and paths no operation or extra route declares, are never proxied. Darban
// may refuse more than TSF (fail closed), never less.
func TestProxiedRequestsReachTheOperationTSFRuns(t *testing.T) {
	segments := []string{"v1", "items", "{a}", "items{batch}", "x{y}", "item{s}", "{b}"}
	requests := []string{"v1", "items", "itemsZ", "items:batch", "x:y", "xQ", "zz", "item:s", "itemZ", "al"}
	methods := []string{http.MethodGet, http.MethodPost}
	random := rand.New(rand.NewSource(42))
	counts := map[string]int{}
	for round := 0; round < 3000; round++ {
		var operations []propertyOperation
		seen := map[string]bool{}
		for range 2 + random.Intn(5) {
			parts := make([]string, 1+random.Intn(3))
			for i := range parts {
				parts[i] = segments[random.Intn(len(segments))]
				if parameterSegment(parts[i]) {
					parts[i] = fmt.Sprintf("{%s%d}", strings.Trim(parts[i], "{}"), i)
				}
			}
			operation := propertyOperation{methods[random.Intn(len(methods))], "/" + strings.Join(parts, "/"),
				[]string{"selected", "unselected", "internal"}[random.Intn(3)]}
			if seen[operation.method+operation.path] {
				continue
			}
			seen[operation.method+operation.path] = true
			if operation.kind == "selected" && !templatePath(operation.path) {
				operation.kind = "unselected"
			}
			operations = append(operations, operation)
		}
		// Extra routes with a trailing /* that the backend serves itself.
		var extras []extraRoute
		extraShapes := map[string]bool{}
		for range random.Intn(3) {
			parts := []string{[]string{"v1", "items", "{e}"}[random.Intn(3)]}
			if random.Intn(2) == 0 {
				parts = append(parts, []string{"v1", "items", "{f}"}[random.Intn(3)])
			}
			extra := extraRoute{methods[random.Intn(len(methods))], "/" + strings.Join(parts, "/") + "/*", extraAuthNone, false}
			if shape := extra.Method + pathShape(extra.Path); !extraShapes[shape] {
				extraShapes[shape] = true
				extras = append(extras, extra)
				operations = append(operations, propertyOperation{extra.Method, extra.Path, "extra"})
			}
		}
		// Sometimes alias a selected operation at /al followed by its path,
		// which TSF sees as one more route to the same backend path.
		aliased := -1
		if random.Intn(2) == 0 {
			var selected []int
			for i, operation := range operations {
				if operation.kind == "selected" {
					selected = append(selected, i)
				}
			}
			if len(selected) > 0 {
				aliased = selected[random.Intn(len(selected))]
			}
		}
		byPath := map[string]string{}
		var order []string
		selection := []operationSelection{{Method: "get", Path: "/sel"}}
		for i, operation := range operations {
			method := strings.ToLower(operation.method)
			if operation.kind == "extra" {
				continue
			}
			if _, ok := byPath[operation.path]; !ok {
				order = append(order, operation.path)
			}
			if operation.kind == "internal" {
				byPath[operation.path] += "    " + method + ":\n      x-darban-visibility: internal\n"
				continue
			}
			byPath[operation.path] += fmt.Sprintf("    %s:\n      operationId: op%d\n      security: [{account: []}]\n      responses: {'200': {description: OK}}\n", method, i)
			if i == aliased {
				byPath[operation.path] += fmt.Sprintf("      x-darban-aliases: [{path: '/al%s'}]\n", operation.path)
			}
			if operation.kind == "selected" {
				selection = append(selection, operationSelection{Method: method, Path: operation.path})
			}
		}
		if aliased >= 0 {
			operations = append(operations, propertyOperation{operations[aliased].method, "/al" + operations[aliased].path, "alias"})
		}
		openAPI := "openapi: 3.1.0\npaths:\n" + anonymousOperation("get", "/sel", "sel")
		for _, path := range order {
			openAPI += "  " + path + ":\n" + byPath[path]
		}
		openAPI += "components:\n  securitySchemes:\n    account: {type: http, scheme: bearer}\n"
		probe := upstreamBindings{Hostname: "api.example.net",
			Services: map[string]serviceBinding{"shop": {Prefix: "/shop", Origin: "http://shop.fixtures.svc.cluster.local:80", Operations: selection, ExtraRoutes: extras}}}
		if _, report := compile([]registration{{serviceName: "shop", rewrites: "[]", openAPI: openAPI}}, probe, nil); report.services["shop"].rejection != "" {
			counts["rejected"]++ // for example, two operations of one shape
			continue
		}
		r := newPropertyRig(t, selection, extras, openAPI)
		for range 15 {
			parts := make([]string, 1+random.Intn(3))
			for i := range parts {
				parts[i] = requests[random.Intn(len(requests))]
			}
			path, method := "/"+strings.Join(parts, "/"), methods[random.Intn(len(methods))]
			code, authorized, sent := r.do(method, "/shop"+path)
			chosen, found := tsfSelect(operations, method, path)
			counts["checked"]++
			switch {
			case code != http.StatusTeapot:
				counts["refused"]++
				if code != http.StatusNotFound {
					t.Errorf("%s /shop%s refused with %d", method, path, code)
				}
			case !authorized:
				counts["extra"]++
				if !found || chosen.kind != "extra" || sent != method+" "+path {
					t.Errorf("%s /shop%s was served without the gateway's authorization as %q, but TSF runs %v %v; operations %v", method, path, sent, chosen, found, operations)
				}
			case found && chosen.kind == "alias":
				// The backend runs the aliased operation at the sent path, or the
				// alias would reach another route through its parameters.
				counts["alias"]++
				target, reached := tsfSelect(operations, method, strings.TrimPrefix(path, "/al"))
				if sent != method+" "+strings.TrimPrefix(path, "/al") || !reached || target.kind != "selected" || "/al"+target.path != chosen.path {
					t.Errorf("%s /shop%s reached the alias's backend as %q, where TSF runs %v %v; operations %v", method, path, sent, target, reached, operations)
				}
			default:
				counts["contract"]++
				if !found || chosen.kind != "selected" || sent != method+" "+path {
					t.Errorf("%s /shop%s took the contract's policy as %q, but TSF runs %v %v; operations %v", method, path, sent, chosen, found, operations)
				}
			}
		}
	}
	if counts["checked"] < 10000 || counts["contract"] == 0 || counts["refused"] == 0 || counts["extra"] == 0 || counts["alias"] == 0 {
		t.Fatalf("too little coverage: %v", counts)
	}
	t.Logf("counts %v", counts)
}
