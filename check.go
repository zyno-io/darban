package main

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
)

// contractCheck is a -check-contract run: one service's OpenAPI, compiled as
// the live gateway would compile it.
type contractCheck struct {
	openAPIPath, service string
	// contractsPath is an optional GatewayContract list of the live
	// contracts. The service's own entry there supplies its upstream, prefix,
	// rewrites and defaultVisibility, and is replaced by the checked contract.
	contractsPath string
	// rewritesPath, upstream and prefix, when set, replace those of the live
	// entry.
	rewritesPath, upstream, prefix string
}

// run compiles the service's contract against the bindings, with the other
// live contracts established as their last good ones, as a running gateway
// holds them. It fails when the contract would be rejected, or when one of
// its aliases would be denied.
func (c contractCheck) run(w io.Writer, bindings upstreamBindings) error {
	if !serviceName.MatchString(c.service) {
		return fmt.Errorf("-service %q is not a service name", c.service)
	}
	openAPI, err := os.ReadFile(c.openAPIPath)
	if err != nil {
		return err
	}
	var live []registration
	if c.contractsPath != "" {
		if live, err = loadContractList(c.contractsPath); err != nil {
			return err
		}
	}
	reg := registration{serviceName: c.service, rewrites: "[]"}
	namespace := ""
	var others []registration
	for _, existing := range live {
		if existing.serviceName == c.service {
			// A live entry that failed to decode supplies nothing.
			if existing.invalid == nil {
				reg = existing
			}
			continue
		}
		if existing.invalid == nil && namespace == "" {
			namespace = existing.namespace
		}
		others = append(others, existing)
	}
	reg.openAPI, reg.invalid = string(openAPI), nil
	if reg.namespace == "" {
		reg.namespace = namespace
	}
	if c.rewritesPath != "" {
		rewrites, err := os.ReadFile(c.rewritesPath)
		if err != nil {
			return err
		}
		reg.rewrites = string(rewrites)
	}
	if c.upstream != "" {
		reg.upstream = c.upstream
		if reg.namespace == "" {
			// <svc>.<ns>... names the namespace when no live contract does.
			if parts := strings.Split(hostOf(c.upstream), "."); len(parts) > 1 {
				reg.namespace = parts[1]
			}
		}
	}
	if c.prefix != "" {
		reg.prefix = c.prefix
	}
	bindings.requireAuthz = true
	_, established := compile(live, bindings, nil)
	compiled, report := compile(append(others, reg), bindings, established.accepted)
	outcome, known := report.services[c.service]
	switch {
	case !known:
		return errors.New("the service was not compiled")
	case outcome.rejection != "":
		return errors.New(outcome.rejection)
	case outcome.serving != servingCurrent:
		return fmt.Errorf("service %s: the contract would not be served", c.service)
	case len(outcome.warnings) > 0:
		return fmt.Errorf("service %s: %s", c.service, strings.Join(outcome.warnings, "; "))
	}
	aliases := 0
	routed := make(map[operationKey]bool)
	for _, route := range compiled.routes {
		if route.alias != nil && route.alias.owner == c.service {
			aliases++
			routed[route.key] = true
		}
	}
	// The gateway answers an alias of an internal operation, or into one,
	// and one of an operation the bindings' operations leave out, with 404,
	// so the check fails on them. A disabled service answers everything with
	// 503, so its aliases are not checked.
	note := ""
	if unit := report.accepted[c.service]; unit != nil && !unit.binding.enabled() {
		note = " (disabled: every request gets 503)"
	} else if unit != nil {
		for _, from := range slices.SortedFunc(maps.Keys(unit.aliases), compareOperationKeys) {
			if !routed[from] {
				return fmt.Errorf("service %s: alias %s %s is denied: its source or target is internal", c.service, from.method, from.path)
			}
		}
		for _, from := range slices.SortedFunc(maps.Keys(unit.unselectedAliases), compareOperationKeys) {
			return fmt.Errorf("service %s: alias %s %s is refused: bindings.services.%s.operations leaves its operation out", c.service, from.method, from.path, c.service)
		}
	}
	segments := ""
	if len(outcome.segments) > 0 {
		segments = " segments=" + strings.Join(outcome.segments, ",")
	}
	_, err = fmt.Fprintf(w, "contract %s ok: routes=%d documented=%d denied=%d aliases=%d%s%s\n",
		c.service, outcome.counts.routes, outcome.counts.documented, outcome.counts.denied, aliases, segments, note)
	return err
}

// hostOf returns the host of a URL such as http://svc.ns.svc:80/mount.
func hostOf(raw string) string {
	_, rest, _ := strings.Cut(raw, "://")
	host, _, _ := strings.Cut(rest, "/")
	host, _, _ = strings.Cut(host, ":")
	return host
}
