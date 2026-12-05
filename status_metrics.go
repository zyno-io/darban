package main

import (
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
)

// statusCollector reports the facts of /status as gauges, computed from the
// same statusResponse at every scrape, so it holds no state of its own and
// always reads the current gateway and snapshot. Its label sets are closed:
// service names and states come from the bindings and the code, never from a
// caller.
type statusCollector struct {
	build func() statusResponse

	ready, revision, rejected, state, routes, bindingsFailed, upstream *prometheus.Desc
}

func newStatusCollector(build func() statusResponse) *statusCollector {
	return &statusCollector{
		build: build,
		ready: prometheus.NewDesc("darban_ready",
			"1 when /status reports ready, 0 while the gateway is starting or draining.", nil, nil),
		revision: prometheus.NewDesc("darban_revision_info",
			"Always 1. The first 12 hex characters of the active bindings and contract revisions, empty when there is none; replicas that disagree show different labels.",
			[]string{"bindings", "contract"}, nil),
		rejected: prometheus.NewDesc("darban_contract_rejected",
			"1 while the latest contract of the service is rejected, so its last good contract (if any) keeps serving; 0 once an accepted contract replaces it.",
			[]string{"service"}, nil),
		state: prometheus.NewDesc("darban_contract_state",
			"1 for the current contract state of the service: serving, serving_last_good, not_installed, closed or disabled. Only the current state is exported.",
			[]string{"service", "state"}, nil),
		routes: prometheus.NewDesc("darban_contract_routes",
			"Public operations the active snapshot routes for the service.", []string{"service"}, nil),
		bindingsFailed: prometheus.NewDesc("darban_bindings_reload_failed",
			"1 while a bindings reload failure is recorded, 0 otherwise. The failure clears when the bindings file returns to the active content; a later successful reload of different content does not clear it.",
			nil, nil),
		upstream: prometheus.NewDesc("darban_upstream_ready",
			"1 when the upstream has ready endpoints (or is a local target), 0 when it has none or its endpoints are not yet known. Roles with no origin configured are not exported.",
			[]string{"service", "role"}, nil),
	}
}

func (c *statusCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, desc := range []*prometheus.Desc{c.ready, c.revision, c.rejected, c.state, c.routes, c.bindingsFailed, c.upstream} {
		ch <- desc
	}
}

func (c *statusCollector) Collect(ch chan<- prometheus.Metric) {
	report := c.build()
	gauge := func(desc *prometheus.Desc, value float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, value, labels...)
	}
	flag := func(on bool) float64 {
		if on {
			return 1
		}
		return 0
	}
	gauge(c.ready, flag(report.Ready))
	gauge(c.revision, 1, short(report.BindingsRevision), short(report.ContractRevision))
	for _, contract := range report.Contracts {
		gauge(c.rejected, flag(contract.Rejected), contract.Service)
		gauge(c.state, 1, contract.Service, contract.State)
		gauge(c.routes, float64(contract.Routes), contract.Service)
	}
	gauge(c.bindingsFailed, flag(report.LastBindingsError != nil))
	for _, upstream := range report.Upstreams {
		switch upstream.State {
		case endpointNotConfigured:
		case endpointReady, endpointLocal:
			gauge(c.upstream, 1, upstream.Service, upstream.Role)
		default:
			gauge(c.upstream, 0, upstream.Service, upstream.Role)
		}
	}
}

// registerStatus adds the status metrics to the registry, once per observer:
// a second registration would panic, and the first reads the live gateway
// through buildStatus anyway. A nil observer does nothing.
func (o *observer) registerStatus(g *gateway, active *atomic.Pointer[snapshot], draining *atomic.Bool) {
	if o == nil {
		return
	}
	o.statusOnce.Do(func() {
		o.registry.MustRegister(newStatusCollector(func() statusResponse {
			report, _ := g.buildStatus(active, draining)
			return report
		}))
	})
}
