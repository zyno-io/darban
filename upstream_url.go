package main

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	// dns1035 is a Kubernetes Service name.
	dns1035 = regexp.MustCompile(`^[a-z]([-a-z0-9]*[a-z0-9])?$`)
	// dns1123 is a Kubernetes namespace name.
	dns1123 = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
)

// parseContractUpstream validates a GatewayContract spec.upstream URL and
// returns the normalized origin, with the port explicit, and the upstream mount
// taken from the URL path. In Kubernetes mode the Service must live in the
// contract's own namespace. In local manifest mode (local) loopback hosts are
// allowed and any namespace is accepted.
func parseContractUpstream(raw, namespace string, local bool) (origin, mount string, err error) {
	if strings.ContainsAny(raw, "?#") {
		return "", "", errors.New("must not have a query or fragment")
	}
	target, err := url.Parse(raw)
	if err != nil {
		return "", "", errors.New("invalid URL")
	}
	switch {
	case target.Scheme != "http" && target.Scheme != "https":
		return "", "", errors.New("scheme must be http or https")
	case target.User != nil || strings.Contains(raw, "@"):
		return "", "", errors.New("must not have userinfo")
	case target.Opaque != "" || target.Hostname() == "":
		return "", "", errors.New("must be an absolute URL with a host")
	}
	if port := target.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return "", "", errors.New("invalid port")
		}
	}
	host := strings.ToLower(target.Hostname())
	// Local manifests may name a loopback process.
	if loopback := local && (host == "localhost" || net.ParseIP(host).IsLoopback()); !loopback {
		if host, err = serviceHost(host, namespace, local); err != nil {
			return "", "", err
		}
	}
	if path := target.Path; path != "" {
		switch {
		case target.EscapedPath() != path:
			return "", "", errors.New("path must not contain escapes")
		case strings.HasSuffix(path, "/"):
			return "", "", errors.New("path must not end with /")
		case !literalPath.MatchString(path):
			return "", "", fmt.Errorf("path %q is not a literal path", path)
		}
		mount = path
	}
	origin = target.Scheme + "://" + net.JoinHostPort(host, effectivePort(target))
	if _, err := upstreamOrigin(origin, local); err != nil {
		return "", "", err
	}
	return origin, mount, nil
}

// serviceHost expands <svc>, <svc>.<ns>, <svc>.<ns>.svc and
// <svc>.<ns>.svc.cluster.local to the full Service DNS name and checks that
// the namespace is the contract's own.
func serviceHost(host, namespace string, local bool) (string, error) {
	parts := strings.Split(host, ".")
	var service, ns string
	switch {
	case len(parts) == 1:
		service, ns = parts[0], namespace
	case len(parts) == 2:
		service, ns = parts[0], parts[1]
	case len(parts) == 3 && parts[2] == "svc":
		service, ns = parts[0], parts[1]
	case len(parts) == 5 && parts[2] == "svc" && parts[3] == "cluster" && parts[4] == "local":
		service, ns = parts[0], parts[1]
	default:
		return "", fmt.Errorf("host %q is not a Kubernetes Service name", host)
	}
	if ns == "" {
		return "", errors.New("a Service host without a namespace needs a Kubernetes contract")
	}
	if !dns1035.MatchString(service) || len(service) > 63 {
		return "", fmt.Errorf("%q is not a valid Service name", service)
	}
	if !local && ns != namespace {
		return "", fmt.Errorf("Service namespace %q must be the contract's namespace %q", ns, namespace)
	}
	if !dns1123.MatchString(ns) || len(ns) > 63 {
		return "", fmt.Errorf("%q is not a valid namespace", ns)
	}
	return service + "." + ns + ".svc.cluster.local", nil
}

// resolveBinding merges a contract with its optional bindings entry into the
// effective per-service binding. The contract supplies the defaults: the
// origin and mount from spec.upstream, and the prefix from spec.prefix or
// /<name>. Each field the entry sets overrides them, and the entry adds the
// fields only bindings carry. The second result describes the overrides, for
// logging.
func resolveBinding(reg registration, bindings upstreamBindings) (serviceBinding, string, error) {
	name := reg.serviceName
	static := bindings.Services[name]
	binding := static
	if reg.prefix != "" && !prefixPath.MatchString(reg.prefix) {
		return binding, "", fmt.Errorf("spec.prefix %q is invalid", reg.prefix)
	}
	var origin, mount string
	if reg.upstream != "" {
		var err error
		if origin, mount, err = parseContractUpstream(reg.upstream, reg.namespace, reg.local); err != nil {
			return binding, "", fmt.Errorf("spec.upstream: %w", err)
		}
	}
	if binding.Origin == "" {
		binding.Origin = origin
	}
	if binding.Mount == "" {
		binding.Mount = mount
	}
	if binding.Prefix == "" {
		binding.Prefix = reg.prefix
	}
	if binding.Prefix == "" {
		binding.Prefix = "/" + name
	}
	if binding.Origin == "" {
		return binding, "", fmt.Errorf("no upstream: set spec.upstream or bindings.services.%s.origin", name)
	}
	if len(binding.LegacyHosts) > 0 && binding.Mount != "" {
		// A legacy host serves the backend's own paths, so it cannot strip a
		// mount.
		return binding, "", fmt.Errorf("legacyHosts need an upstream without a mount, not %q", binding.Mount)
	}
	// A bindings entry reserves its prefix for its own service, with or
	// without a contract.
	for _, other := range slices.Sorted(maps.Keys(bindings.Services)) {
		reserved := bindings.Services[other].Prefix
		if reserved == "" {
			reserved = "/" + other
		}
		if other != name && reserved == binding.Prefix {
			return binding, "", fmt.Errorf("prefix %s is reserved by bindings.services.%s", binding.Prefix, other)
		}
		if other != name && slices.Contains(bindings.Services[other].LegacyPrefixes, binding.Prefix) {
			return binding, "", fmt.Errorf("prefix %s is a legacy prefix of bindings.services.%s", binding.Prefix, other)
		}
	}
	if reason, reserved := reservedPrefixes(bindings)[binding.Prefix]; reserved {
		return binding, "", fmt.Errorf("prefix %s collides with %s", binding.Prefix, reason)
	}
	if err := binding.validate(name, bindings, reg.local, false); err != nil {
		return binding, "", err
	}

	var differences []string
	if static.Origin != "" && origin != "" && static.Origin != origin {
		differences = append(differences, fmt.Sprintf("origin %s (spec.upstream %s)", static.Origin, origin))
	}
	if static.Mount != "" && reg.upstream != "" && static.Mount != mount {
		differences = append(differences, fmt.Sprintf("mount %q (spec.upstream path %q)", static.Mount, mount))
	}
	if static.Prefix != "" && reg.prefix != "" && static.Prefix != reg.prefix {
		differences = append(differences, fmt.Sprintf("prefix %s (spec.prefix %s)", static.Prefix, reg.prefix))
	}
	note := ""
	if len(differences) > 0 {
		note = fmt.Sprintf("service %s: bindings override the contract: %s", name, strings.Join(differences, "; "))
	}
	return binding, note, nil
}

// reservedPrefixes maps each first path segment Darban serves itself to a
// description: the OpenAPI document endpoints, which gateway.serve answers
// before service routing, and the authorizer path.
func reservedPrefixes(bindings upstreamBindings) map[string]string {
	reserved := make(map[string]string)
	add := func(path, reason string) {
		if prefix := routePrefix(path); path != "" && path != "/" && prefix != "" {
			reserved[prefix] = reason
		}
	}
	add(bindings.OpenAPI.YAMLPath, "the OpenAPI YAML path "+bindings.OpenAPI.YAMLPath)
	add(bindings.OpenAPI.JSONPath, "the OpenAPI JSON path "+bindings.OpenAPI.JSONPath)
	if bindings.Authz != "" {
		add(bindings.Authorization.Path, "the authorization path "+bindings.Authorization.Path)
	}
	return reserved
}
