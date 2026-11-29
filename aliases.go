package main

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// aliasCounterKey names an alias by its owner's service and its public
// method and path template.
type aliasCounterKey struct {
	service, method, path string
	// legacy marks a legacy prefix's template: the route's, under it.
	legacy bool
}

// aliasCounters counts the requests each alias routed. A bindings reload or
// a new snapshot keeps the counts.
type aliasCounters struct {
	counts sync.Map // aliasCounterKey -> *atomic.Uint64
}

func (c *aliasCounters) counter(key aliasCounterKey) *atomic.Uint64 {
	if value, ok := c.counts.Load(key); ok {
		return value.(*atomic.Uint64)
	}
	value, _ := c.counts.LoadOrStore(key, new(atomic.Uint64))
	return value.(*atomic.Uint64)
}

func (c *aliasCounters) add(alias *routeAlias) {
	c.counter(aliasCounterKey{service: alias.owner, method: alias.key.method, path: alias.key.path}).Add(1)
}

// aliasMetric is one alias's hit count in /metrics.
type aliasMetric struct {
	Service string `json:"service"`
	Method  string `json:"method"`
	Path    string `json:"path"`
	Hits    uint64 `json:"hits"`
	// Legacy marks a route reached under a legacy prefix.
	Legacy bool `json:"legacy,omitempty"`
}

// metrics is the /metrics document.
type metrics struct {
	Requests  uint64        `json:"requests"`
	CPUMicros int64         `json:"cpuMicros"`
	Aliases   []aliasMetric `json:"aliases"`
}

// list returns the hit count of every alias the snapshot routes, in service,
// path and method order.
func (c *aliasCounters) list(active *snapshot) []aliasMetric {
	out := []aliasMetric{}
	if active == nil {
		return out
	}
	for _, route := range active.routes {
		if alias := route.alias; alias != nil {
			key := aliasCounterKey{service: alias.owner, method: alias.key.method, path: alias.key.path}
			out = append(out, aliasMetric{key.service, key.method, key.path, c.counter(key).Load(), false})
		}
	}
	// Legacy prefix routes appear once they are used, while the prefix is.
	c.counts.Range(func(value, count any) bool {
		key := value.(aliasCounterKey)
		if key.legacy && active.legacyPrefixes[routePrefix(key.path)] == key.service {
			out = append(out, aliasMetric{key.service, key.method, key.path, count.(*atomic.Uint64).Load(), true})
		}
		return true
	})
	slices.SortFunc(out, func(a, b aliasMetric) int {
		return cmp.Or(strings.Compare(a.Service, b.Service), strings.Compare(a.Path, b.Path), strings.Compare(a.Method, b.Method))
	})
	return out
}

// announceAlias counts a request an alias routes and sets the headers that
// point its caller to the canonical path: Deprecation and Sunset when the
// alias sets them, and a successor-version Link to the canonical public path
// with the request's parameters. A legacy host's link names the canonical
// hostname, which serves that path.
func (g *gateway) announceAlias(w http.ResponseWriter, alias *routeAlias, params map[string]string, legacy bool) {
	g.aliasHits.add(alias)
	headers := w.Header()
	if alias.deprecated {
		headers.Set("Deprecation", "true")
	}
	if !alias.sunset.IsZero() {
		headers.Set("Sunset", alias.sunset.Format(http.TimeFormat))
	}
	successor := publicURLPath(alias.successor, params)
	if legacy {
		successor = "https://" + g.bindings.Hostname + successor
	}
	headers.Add("Link", "<"+successor+`>; rel="successor-version"`)
}

// aliasReaches reports whether an alias's successor path, filled with the
// decoded parameters the alias matched, is matched as the alias's own target
// route: not a literal sibling, a denied or unselected operation, an extra
// route or another alias.
func (s *snapshot) aliasReaches(alias *routeAlias, params map[string]string) bool {
	segments := strings.Split(strings.TrimPrefix(alias.successor, "/"), "/")
	for i, segment := range segments {
		if parameterSegment(segment) {
			value, ok := params[strings.Trim(segment, "{}")]
			if !ok {
				return false
			}
			segments[i] = value
		}
	}
	entry := s.routeTable().lookup(alias.key.method, segments)
	return entry != nil && entry.kind == entryRoute && entry.key == operationKey{alias.key.method, alias.successor} &&
		entry.route.alias == nil
}

// announceLegacyPrefix marks a response to a request under a legacy prefix
// as deprecated, names the canonical path as its successor unless an alias
// already did, and counts it by the route's template under the prefix.
func (g *gateway) announceLegacyPrefix(w http.ResponseWriter, service string, binding serviceBinding, legacy string, route registeredRoute, canonical string) {
	template := route.key.path
	if !binding.root() {
		template = strings.TrimPrefix(template, binding.Prefix)
	}
	g.aliasHits.counter(aliasCounterKey{service: service, method: route.key.method, path: legacy + template, legacy: true}).Add(1)
	headers := w.Header()
	headers.Set("Deprecation", "true")
	if route.alias == nil {
		headers.Add("Link", "<"+canonical+`>; rel="successor-version"`)
	}
}

// publicURLPath fills a public template with the matched, decoded parameters,
// each escaped as one path segment.
func publicURLPath(template string, params map[string]string) string {
	segments := strings.Split(template, "/")
	for i, segment := range segments {
		if value, ok := params[strings.Trim(segment, "{}")]; ok && parameterSegment(segment) {
			segments[i] = url.PathEscape(value)
		}
	}
	return strings.Join(segments, "/")
}
