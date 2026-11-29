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
	c.counter(aliasCounterKey{alias.owner, alias.key.method, alias.key.path}).Add(1)
}

// aliasMetric is one alias's hit count in /metrics.
type aliasMetric struct {
	Service string `json:"service"`
	Method  string `json:"method"`
	Path    string `json:"path"`
	Hits    uint64 `json:"hits"`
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
			key := aliasCounterKey{alias.owner, alias.key.method, alias.key.path}
			out = append(out, aliasMetric{key.service, key.method, key.path, c.counter(key).Load()})
		}
	}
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
