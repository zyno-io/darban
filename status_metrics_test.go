package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// gaugeSeries is every series of a gauge in the registry, by its labels in
// name order ("service=alpha,state=closed"), with its value.
func gaugeSeries(t *testing.T, o *observer, name string) map[string]float64 {
	t.Helper()
	families, err := o.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, metric := range family.Metric {
			var labels []string
			for _, pair := range metric.Label {
				labels = append(labels, pair.GetName()+"="+pair.GetValue())
			}
			out[strings.Join(labels, ",")] = metric.Gauge.GetValue()
		}
	}
	return out
}

type statusMetricsRig struct {
	h        *skipHarness
	draining atomic.Bool
}

// newStatusMetricsRig serves alpha (its second contract rejected, so the
// first keeps serving), beta (good) and gamma (bound, no contract).
func newStatusMetricsRig(t *testing.T) *statusMetricsRig {
	t.Helper()
	bindings := originBindings(teapotUpstream(t), "alpha", "beta", "gamma")
	bindings.Services["gamma"] = serviceBinding{Prefix: "/gamma", Origin: "http://gamma.metrics.svc.cluster.local:3000", DebugOrigin: "http://gamma-debug.metrics.svc.cluster.local:3000"}
	r := &statusMetricsRig{h: newSkipHarness(t, bindings)}
	r.h.g.bindingsRevision = strings.Repeat("ab", 32)
	r.h.apply(contractFor("alpha", "/items", "listAlpha"), contractFor("beta", "/items", "listBeta"))
	r.h.apply(contractFor("alpha", "/items", "listAlpha", badVisibility), contractFor("beta", "/items", "listBeta"))
	r.h.g.obs.registerStatus(r.h.g, &r.h.active, &r.draining)
	return r
}

func TestStatusMetricsReportContractsAndUpstreams(t *testing.T) {
	r := newStatusMetricsRig(t)
	obs := r.h.g.obs
	rejected := gaugeSeries(t, obs, "darban_contract_rejected")
	if rejected["service=alpha"] != 1 || rejected["service=beta"] != 0 {
		t.Errorf("rejected: %v", rejected)
	}
	states := gaugeSeries(t, obs, "darban_contract_state")
	if len(states) != 3 || states["service=alpha,state=serving_last_good"] != 1 || states["service=beta,state=serving"] != 1 ||
		states["service=gamma,state=closed"] != 1 {
		t.Errorf("states: %v", states)
	}
	if routes := gaugeSeries(t, obs, "darban_contract_routes"); routes["service=beta"] != 1 || routes["service=gamma"] != 0 {
		t.Errorf("routes: %v", routes)
	}
	if got := gaugeSeries(t, obs, "darban_ready"); got[""] != 1 {
		t.Errorf("ready: %v", got)
	}
	if got := gaugeSeries(t, obs, "darban_bindings_reload_failed"); got[""] != 0 {
		t.Errorf("bindings reload failed: %v", got)
	}
	// Loopback origins are local targets, so ready; the Service origins have
	// no endpoint informer, so their state is unknown. Roles without an
	// origin are left out.
	upstream := gaugeSeries(t, obs, "darban_upstream_ready")
	if len(upstream) != 4 || upstream["role=primary,service=alpha"] != 1 || upstream["role=primary,service=gamma"] != 0 || upstream["role=debug,service=gamma"] != 0 {
		t.Errorf("upstream: %v", upstream)
	}
	if _, ok := upstream["role=debug,service=alpha"]; ok {
		t.Errorf("a debug role with no origin was reported: %v", upstream)
	}
	// The bindings revision is a 64-character hash and the label its first 12.
	if got := gaugeSeries(t, obs, "darban_revision_info"); len(got) != 1 || got["bindings="+strings.Repeat("ab", 6)+",contract="+short(r.h.active.Load().revision)] != 1 {
		t.Errorf("revision: %v", got)
	}
}

func TestStatusMetricsRevisionLabelsAreTwelveCharacters(t *testing.T) {
	r := newStatusMetricsRig(t)
	r.h.active.Store(&snapshot{revision: strings.Repeat("cd", 32), gateway: r.h.g})
	for series := range gaugeSeries(t, r.h.g.obs, "darban_revision_info") {
		for _, pair := range strings.Split(series, ",") {
			if value := pair[strings.Index(pair, "=")+1:]; len(value) != 12 {
				t.Errorf("%s has %d characters, want 12", pair, len(value))
			}
		}
	}
}

func TestStatusMetricsReadyFollowsDrainingAndStartup(t *testing.T) {
	r := newStatusMetricsRig(t)
	obs := r.h.g.obs
	r.draining.Store(true)
	if got := gaugeSeries(t, obs, "darban_ready"); got[""] != 0 {
		t.Errorf("draining: %v", got)
	}
	r.draining.Store(false)
	snapshot := r.h.active.Swap(nil)
	if got := gaugeSeries(t, obs, "darban_ready"); got[""] != 0 {
		t.Errorf("starting: %v", got)
	}
	r.h.active.Store(snapshot)
	if got := gaugeSeries(t, obs, "darban_ready"); got[""] != 1 {
		t.Errorf("ready again: %v", got)
	}
}

func TestStatusMetricsFollowABindingsReloadWithoutReregistering(t *testing.T) {
	r := newStatusMetricsRig(t)
	obs := r.h.g.obs
	before := r.h.active.Load().gateway
	next := r.h.g.bindings
	off := false
	next.AccessLog = accessLogConfig{Enabled: &off}
	revision := strings.Repeat("ef", 32)
	if _, err := r.h.rec.reloadBindings(next, revision, time.Now()); err != nil {
		t.Fatal(err)
	}
	if r.h.active.Load().gateway == before {
		t.Fatal("the reload kept the gateway")
	}
	if got := gaugeSeries(t, obs, "darban_revision_info"); got["bindings="+strings.Repeat("ef", 6)+",contract="+short(r.h.active.Load().revision)] != 1 || len(got) != 1 {
		t.Errorf("revision after reload: %v", got)
	}
	// A second wiring of the same observer is a no-op, not a panic.
	r.h.g.obs.registerStatus(r.h.active.Load().gateway, &r.h.active, &r.draining)
	// A failed reload shows until it clears.
	r.h.g.bindingsStatus.failed(io.EOF, "", time.Now())
	if got := gaugeSeries(t, obs, "darban_bindings_reload_failed"); got[""] != 1 {
		t.Errorf("failed reload: %v", got)
	}
	r.h.g.bindingsStatus.clear()
	if got := gaugeSeries(t, obs, "darban_bindings_reload_failed"); got[""] != 0 {
		t.Errorf("cleared: %v", got)
	}
}

func TestStatusMetricsAreOnlyOnTheMetricsPortAndNilObserverIsSafe(t *testing.T) {
	r := newStatusMetricsRig(t)
	res := httptest.NewRecorder()
	r.h.g.obs.metricsMux().ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if body := res.Body.String(); !strings.Contains(body, "darban_contract_rejected{service=\"alpha\"} 1") ||
		!strings.Contains(body, "darban_contract_rejected{service=\"beta\"} 0") {
		t.Errorf("metrics page:\n%s", body)
	}
	res = httptest.NewRecorder()
	r.h.g.obs.metricsMux().ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/status", nil))
	if res.Code != http.StatusNotFound {
		t.Errorf("/status on the metrics port: %d", res.Code)
	}
	var none *observer
	none.registerStatus(r.h.g, &r.h.active, &r.draining)
}

func TestBindingsReloadFailureClearsOnASuccessfulReload(t *testing.T) {
	origin := teapotUpstream(t)
	r := newReloadRig(t, reloadBindingsJSON(origin, ""))
	var draining atomic.Bool
	r.first.obs.registerStatus(r.first, &r.active, &draining)
	failed := func() float64 { return gaugeSeries(t, r.first.obs, "darban_bindings_reload_failed")[""] }
	r.files.write(reloadBindingsJSON(origin, `, "prefix": "/Bad"`))
	r.waitFor("error", func() bool { return r.status().LastBindingsError != nil })
	if failed() != 1 {
		t.Fatalf("rejected reload: gauge %v, want 1", failed())
	}
	r.files.write(reloadBindingsJSON(origin, `, "enabled": false`))
	r.waitFor("error cleared", func() bool { return r.status().LastBindingsError == nil })
	if failed() != 0 {
		t.Errorf("after a successful reload: gauge %v, want 0", failed())
	}
}

func TestAuthorizerUpstreamIsExported(t *testing.T) {
	for name, tc := range map[string]struct {
		authz string
		want  float64
	}{
		"local":   {"http://127.0.0.1:3000", 1},
		"unknown": {"http://authz.metrics.svc.cluster.local:3000", 0},
	} {
		bindings := originBindings(teapotUpstream(t), "alpha")
		bindings.Authz = tc.authz
		h := newSkipHarness(t, bindings)
		h.apply(contractFor("alpha", "/items", "listAlpha"))
		var draining atomic.Bool
		h.g.obs.registerStatus(h.g, &h.active, &draining)
		got, ok := gaugeSeries(t, h.g.obs, "darban_upstream_ready")["role=authorization,service=authz"]
		if !ok || got != tc.want {
			t.Errorf("%s: authz upstream %v (present %v), want %v", name, got, ok, tc.want)
		}
	}
	// No authorizer configured: nothing is exported for it.
	h := newSkipHarness(t, originBindings(teapotUpstream(t), "alpha"))
	h.apply(contractFor("alpha", "/items", "listAlpha"))
	var draining atomic.Bool
	h.g.obs.registerStatus(h.g, &h.active, &draining)
	if _, ok := gaugeSeries(t, h.g.obs, "darban_upstream_ready")["role=authorization,service=authz"]; ok {
		t.Error("authz exported without an authorizer")
	}
}
