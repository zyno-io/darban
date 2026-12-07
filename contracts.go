package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	pathpkg "path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/http/httpguts"

	"sigs.k8s.io/yaml"
)

type registration struct {
	serviceName       string
	openAPI           string
	rewrites          string
	defaultVisibility *operationVisibility
	// invalid marks a registration that could not be decoded. The compiler
	// rejects the service instead of failing the whole contract set.
	invalid error
	// created orders conflicts between changed contracts. Zero when unknown.
	created time.Time
	// upstream and prefix are the contract's spec.upstream and spec.prefix.
	upstream, prefix string
	// namespace is the contract's namespace. local marks a manifest contract,
	// which may name loopback upstreams and any Service namespace.
	namespace string
	local     bool
}

// rewriteRule is a spec.rewrites entry: an alias, under the owner's prefix,
// of an operation of any service with the same method. Both paths are
// operation paths with the same parameter names.
type rewriteRule struct {
	From struct {
		Method string `json:"method"`
		Path   string `json:"path"`
	} `json:"from"`
	To struct {
		ServiceName string `json:"serviceName"`
		Path        string `json:"path"`
	} `json:"to"`
	Visibility string `json:"visibility,omitempty"`
	Deprecated bool   `json:"deprecated,omitempty"`
	Sunset     string `json:"sunset,omitempty"`
}

// operationAlias is an x-darban-aliases entry: an alias of the operation, in
// its own service, at the prefix followed by path.
type operationAlias struct {
	Path       string `json:"path"`
	Visibility string `json:"visibility,omitempty"`
	Deprecated bool   `json:"deprecated,omitempty"`
	Sunset     string `json:"sunset,omitempty"`
}

const aliasesExtension = "x-darban-aliases"

// aliasOptions say how an alias is published and what its responses announce.
type aliasOptions struct {
	// visibility is public or unlisted.
	visibility operationVisibility
	deprecated bool
	// sunset is zero when unset.
	sunset time.Time
}

// parseAliasOptions validates an alias's visibility (unlisted by default) and
// its sunset, an RFC 3339 timestamp or an HTTP-date.
func parseAliasOptions(visibility string, deprecated bool, sunset string) (aliasOptions, error) {
	options := aliasOptions{visibility: visibilityUnlisted, deprecated: deprecated}
	switch operationVisibility(visibility) {
	case "", visibilityUnlisted:
	case visibilityPublic:
		options.visibility = visibilityPublic
	default:
		return options, fmt.Errorf("alias visibility must be public or unlisted, not %q", visibility)
	}
	if sunset != "" {
		when, err := time.Parse(time.RFC3339, sunset)
		if err != nil {
			if when, err = http.ParseTime(sunset); err != nil {
				return options, fmt.Errorf("alias sunset %q must be an RFC 3339 timestamp or an HTTP-date", sunset)
			}
		}
		options.sunset = when.UTC().Truncate(time.Second)
	}
	return options, nil
}

// templateParameters returns the sorted parameter names of an operation path.
func templateParameters(path string) []string {
	var names []string
	for _, segment := range strings.Split(path, "/") {
		if parameterSegment(segment) {
			names = append(names, strings.Trim(segment, "{}"))
		}
	}
	slices.Sort(names)
	return names
}

// readAliases reads an operation's x-darban-aliases: a list of objects with a
// path and optional visibility, deprecated and sunset, and nothing else.
func readAliases(op map[string]any) ([]operationAlias, error) {
	value, exists := op[aliasesExtension]
	if !exists {
		return nil, nil
	}
	if _, isList := value.([]any); !isList {
		return nil, fmt.Errorf("%s must be a list", aliasesExtension)
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var aliases []operationAlias
	if err := decodeJSON(raw, aliasesExtension, &aliases); err != nil {
		return nil, err
	}
	return aliases, nil
}

// serviceBinding is a service's settings. A discovered contract supplies the
// origin, mount and prefix; an entry in bindings.services overrides any of
// them and adds the rest. Every field is optional.
type serviceBinding struct {
	// Origin, Mount and Prefix override the contract's spec.upstream and
	// spec.prefix. Prefix defaults to /<name>. A prefix of / mounts the
	// service at the root: it owns the first path segments its routes use.
	Origin string
	Prefix string
	// segments are a served root service's first path segments, set when
	// the snapshot is built, so its cookies stay within them.
	segments    []string
	Mount       string
	DebugOrigin string
	// Operations narrows the contract to the listed operations.
	Operations []operationSelection
	// ExtraRoutes are paths the service serves that its contract cannot
	// declare, such as probes, static assets and event streams.
	ExtraRoutes []extraRoute `json:",omitempty"`
	// Enabled defaults to true. False serves nothing: the prefix and alternate
	// hosts return 503 and the operations leave the document, while the
	// contract is still validated and keeps its prefix.
	Enabled *bool `json:",omitempty"`
	// Publish defaults to true. False keeps the service's operations out of
	// the combined OpenAPI.
	Publish *bool `json:",omitempty"`
	// Title names the service's tag group in the document; it defaults to
	// the title-cased service name.
	Title string `json:",omitempty"`
	// UpstreamHost replaces the Host header sent upstream. AlternateHosts are
	// other hostnames that reach the service without the prefix.
	UpstreamHost   string   `json:",omitempty"`
	AlternateHosts []string `json:",omitempty"`
	// BackendAuth leaves every operation's authorization to the backend.
	// ForwardRequestHeaders are caller headers such a backend gets although
	// they name an identity, such as tenant selectors.
	BackendAuth           bool     `json:",omitempty"`
	ForwardRequestHeaders []string `json:",omitempty"`
	// BackendCORS lets the backend answer its own CORS, preflights included.
	BackendCORS bool `json:",omitempty"`
	// LongResponsePaths wait LongResponseHeaderTimeout for response headers
	// instead of the regular timeout.
	LongResponsePaths         []string `json:",omitempty"`
	LongResponseHeaderTimeout string   `json:",omitempty"`
}

// published reports whether the service's operations are documented.
func (b serviceBinding) published() bool { return b.Publish == nil || *b.Publish }

// rootPrefix is the prefix of a service mounted at the root.
const rootPrefix = "/"

// root reports whether the service is mounted at the root.
func (b serviceBinding) root() bool { return b.Prefix == rootPrefix }

// join returns the public path of a path below the prefix.
func (b serviceBinding) join(suffix string) string {
	if b.root() {
		if suffix == "" {
			return rootPrefix
		}
		return suffix
	}
	return b.Prefix + suffix
}

// owns reports whether a public path is below the prefix.
func (b serviceBinding) owns(path string) bool {
	if b.root() {
		return len(path) > 1 && strings.HasPrefix(path, "/")
	}
	return strings.HasPrefix(path, b.Prefix+"/")
}

// enabled reports whether the service serves traffic.
func (b serviceBinding) enabled() bool { return b.Enabled == nil || *b.Enabled }

// validate checks the fields of a service binding. Origins are optional
// because a contract can supply them, so only present ones are checked. A
// binding that came from the bindings file also checks its origins.
func (b serviceBinding) validate(name string, bindings upstreamBindings, local, checkOrigins bool) error {
	if !serviceName.MatchString(name) || (b.Prefix != "" && b.Prefix != rootPrefix && !prefixPath.MatchString(b.Prefix)) ||
		(b.Mount != "" && !literalPath.MatchString(b.Mount)) {
		return fmt.Errorf("invalid service binding %q", name)
	}
	extras := make(map[operationKey]bool, len(b.ExtraRoutes))
	for _, extra := range b.ExtraRoutes {
		// A rewritten route's public path is checked against every route
		// when its contract is compiled; here only routes without one.
		key := operationKey{extra.Method, pathShape(extra.Path)}
		if extra.From != "" {
			key.path = "from " + pathShape(extra.From)
		}
		if extras[key] {
			return fmt.Errorf("service %q: duplicate or same-shape extra route %s %s", name, extra.Method, extra.Path)
		}
		extras[key] = true
		if err := extra.validate(b, bindings); err != nil {
			return fmt.Errorf("service %q: %w", name, err)
		}
	}
	if checkOrigins && b.Origin != "" {
		if _, err := upstreamOrigin(b.Origin, local); err != nil {
			return fmt.Errorf("service %q: %w", name, err)
		}
	}
	if b.DebugOrigin != "" {
		if bindings.Debug == (debugConfig{}) {
			return fmt.Errorf("service %q has a debug origin without a debug policy", name)
		}
		if checkOrigins {
			if _, err := upstreamOrigin(b.DebugOrigin, local); err != nil {
				return fmt.Errorf("service %q: %w", name, err)
			}
		}
	}
	if !b.BackendAuth && bindings.Authz == "" && b.protectedRoutes() {
		return fmt.Errorf("service %q authorizes at the gateway, which needs authz (or set backendAuth)", name)
	}
	if b.Title != "" && (strings.TrimSpace(b.Title) != b.Title || strings.IndexFunc(b.Title, unicode.IsControl) >= 0) {
		return fmt.Errorf("service %q: invalid title %q", name, b.Title)
	}
	if b.UpstreamHost != "" && !dnsName.MatchString(b.UpstreamHost) {
		return fmt.Errorf("service %q: invalid upstreamHost %q", name, b.UpstreamHost)
	}
	for _, host := range b.AlternateHosts {
		if !dnsName.MatchString(host) || host == bindings.Hostname {
			return fmt.Errorf("service %q: invalid alternate host %q", name, host)
		}
	}
	if b.LongResponseHeaderTimeout != "" || len(b.LongResponsePaths) > 0 {
		timeout, err := time.ParseDuration(b.LongResponseHeaderTimeout)
		if err != nil || timeout <= 0 || len(b.LongResponsePaths) == 0 {
			return fmt.Errorf("service %q needs both longResponsePaths and a positive longResponseHeaderTimeout", name)
		}
	}
	for _, pattern := range b.LongResponsePaths {
		value := strings.TrimSuffix(pattern, "/*")
		if !strings.HasPrefix(value, "/") || pathpkg.Clean(value) != value || strings.ContainsAny(value, "*%?#\\") {
			return fmt.Errorf("service %q: invalid longResponsePaths entry %q", name, pattern)
		}
	}
	if len(b.ForwardRequestHeaders) > 0 && !b.BackendAuth {
		return fmt.Errorf("service %q sets forwardRequestHeaders, which needs backendAuth", name)
	}
	for i, header := range b.ForwardRequestHeaders {
		canonical := http.CanonicalHeaderKey(header)
		switch {
		case !httpguts.ValidHeaderFieldName(header):
			return fmt.Errorf("service %q: invalid forwardRequestHeaders entry %q", name, header)
		case !httpguts.ValidTrailerHeader(canonical) || canonical == "Upgrade":
			// Hop-by-hop and framing headers belong to the connection.
			return fmt.Errorf("service %q cannot forward request header %q", name, header)
		case managedHeader(canonical, bindings):
			return fmt.Errorf("service %q cannot forward request header %q, which Darban manages", name, header)
		case slices.Contains(b.ForwardRequestHeaders[:i], canonical):
			return fmt.Errorf("service %q lists forwardRequestHeaders entry %q twice", name, header)
		}
		// Earlier entries are already canonical.
		b.ForwardRequestHeaders[i] = canonical
	}
	return nil
}

// protectedRoutes reports whether an extra route needs the gateway's
// authorizer. Contract operations are checked when they are compiled, when
// the gateway serves traffic (requireAuthz).
func (b serviceBinding) protectedRoutes() bool {
	return slices.ContainsFunc(b.ExtraRoutes, func(e extraRoute) bool { return e.Auth == extraAuthGateway })
}

// managedHeader reports whether Darban sets a request header itself, so no
// caller copy of it may pass.
func managedHeader(name string, bindings upstreamBindings) bool {
	return name == "Authorization" || name == "Host" || privateAuthorizationHeader(name) || slices.Contains(forwardedMetadata, name) ||
		strings.HasPrefix(name, "X-Forwarded-") || name == "Forwarded" || slices.Contains(clientAddressHeaders, name) ||
		name == bindings.ClientIP.header()
}

type operationSelection struct {
	Method string
	Path   string
}

// extraRoute is a path a service serves besides its contract
// operations. Path is an upstream path like an operation's, and may end in /*
// for a subtree. Auth is gateway (the authorizer decides) or none (the
// backend does).
type extraRoute struct {
	Method string
	Path   string
	Auth   string
	// From, when set, is the route's public path, as a rewrite's from.path:
	// the full path, under the service's prefix. Path stays the upstream path. Without From, the public path
	// is Path with the mount mapped to the prefix.
	From string `json:",omitempty"`
}

const (
	extraAuthGateway = "gateway"
	extraAuthNone    = "none"
)

var extraMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

func (e extraRoute) validate(binding serviceBinding, bindings upstreamBindings) error {
	base, _ := strings.CutSuffix(e.Path, "/*")
	switch {
	case !slices.Contains(extraMethods, e.Method):
		return fmt.Errorf("extra route %s %s: method must be one of %s", e.Method, e.Path, strings.Join(extraMethods, ", "))
	case !templatePath(base):
		return fmt.Errorf("extra route %s %s: the path must be an operation path, optionally ending in /*", e.Method, e.Path)
	case e.Auth != extraAuthGateway && e.Auth != extraAuthNone:
		return fmt.Errorf("extra route %s %s: auth must be gateway or none", e.Method, e.Path)
	case e.Auth == extraAuthGateway && bindings.Authz == "":
		return fmt.Errorf("extra route %s %s: auth gateway needs authz", e.Method, e.Path)
	case e.Auth == extraAuthGateway && binding.BackendAuth:
		return fmt.Errorf("extra route %s %s: auth gateway on a backendAuth service would be ignored", e.Method, e.Path)
	}
	if _, ok := binding.publicPath(base); !ok {
		return fmt.Errorf("extra route %s %s is outside the mount %q", e.Method, e.Path, binding.Mount)
	}
	if e.From != "" {
		// The public path matches like the upstream one: the same subtree,
		// and the parameters filled in by name, as for aliases.
		from, fromSubtree := strings.CutSuffix(e.From, "/*")
		_, subtree := strings.CutSuffix(e.Path, "/*")
		switch {
		case !templatePath(from) || fromSubtree != subtree:
			return fmt.Errorf("extra route %s %s: from %s must be an operation path, ending in /* exactly when path does", e.Method, e.Path, e.From)
		case !slices.Equal(templateParameters(from), templateParameters(base)):
			return fmt.Errorf("extra route %s %s: from %s must have the same parameter names", e.Method, e.Path, e.From)
		}
	}
	return nil
}

// Some backends already mount routes under their module name. Map that
// upstream mount to the public service prefix. The rest of the path must be a
// valid operation path (see templatePath).
func (b serviceBinding) publicPath(path string) (string, bool) {
	suffix, ok := strings.CutPrefix(path, b.Mount)
	if !ok || !templatePath(suffix) {
		return "", false
	}
	return b.join(suffix), true
}

type upstreamBindings struct {
	BrowserOrigins         []string
	UpstreamRequestHeaders []string
	Hostname               string
	Authz                  string
	Authorization          authorizationConfig
	Debug                  debugConfig
	ContractAPIGroup       string
	Services               map[string]serviceBinding
	DefaultVisibility      *operationVisibility
	OpenAPI                openAPIConfig
	UpstreamTLS            upstreamTLSConfig
	ClientIP               clientIPConfig
	AccessLog              accessLogConfig
	// requireAuthz rejects a contract with operations the gateway must
	// authorize when authz is unset. It is set when the gateway serves
	// traffic, and not for -print-spec or -report, which need no authorizer.
	requireAuthz bool
	// claims maps each first path segment that the bindings reserve, as a
	// service's prefix or for Darban itself, to its owner.
	// compile sets it; a root service's segments must avoid them.
	claims map[string]segmentClaim
}

// segmentClaim is what reserves a first path segment: a service (empty for
// Darban's own paths) and how.
type segmentClaim struct {
	service, reason string
}

// bindingClaims lists the first path segments the bindings reserve.
func bindingClaims(bindings upstreamBindings) map[string]segmentClaim {
	claims := make(map[string]segmentClaim)
	for segment, reason := range reservedPrefixes(bindings) {
		claims[segment] = segmentClaim{"", reason}
	}
	for _, name := range slices.Sorted(maps.Keys(bindings.Services)) {
		binding := bindings.Services[name]
		prefix := binding.Prefix
		if prefix == "" {
			prefix = "/" + name
		}
		if prefix != rootPrefix {
			claims[prefix] = segmentClaim{name, "the prefix of bindings.services." + name}
		}
	}
	return claims
}

type openAPIConfig struct {
	YAMLPath                       string
	JSONPath                       string
	PrefixTags                     string
	PopulateEmptyTags              bool
	OmitOperationExtensionPrefixes []string
	// Info is the composed document's info object.
	Info *openAPIInfo `json:",omitempty"`
	// CacheControl is sent with the documents; it defaults to
	// defaultSpecCacheControl.
	CacheControl string `json:",omitempty"`
}

const defaultSpecCacheControl = "public, max-age=60"

// openAPIInfo is the OpenAPI info object of the composed document.
type openAPIInfo struct {
	Title          string          `json:"title,omitempty"`
	Summary        string          `json:"summary,omitempty"`
	Version        string          `json:"version,omitempty"`
	Description    string          `json:"description,omitempty"`
	TermsOfService string          `json:"termsOfService,omitempty"`
	Contact        *openAPIContact `json:"contact,omitempty"`
	License        *openAPILicense `json:"license,omitempty"`
}

type openAPIContact struct {
	Name  string `json:"name,omitempty"`
	URL   string `json:"url,omitempty"`
	Email string `json:"email,omitempty"`
}

type openAPILicense struct {
	Name       string `json:"name"`
	Identifier string `json:"identifier,omitempty"`
	URL        string `json:"url,omitempty"`
}

// info returns the document's info object, with today's title and version
// by default.
func (c openAPIConfig) info() openAPIInfo {
	info := openAPIInfo{Title: "Darban", Version: "1"}
	if c.Info != nil {
		info = *c.Info
		if info.Title == "" {
			info.Title = "Darban"
		}
		if info.Version == "" {
			info.Version = "1"
		}
	}
	return info
}

func (c openAPIConfig) cacheControl() string {
	if c.CacheControl == "" {
		return defaultSpecCacheControl
	}
	return c.CacheControl
}

func (c openAPIConfig) validate() error {
	if c.CacheControl != "" && (strings.TrimSpace(c.CacheControl) == "" || !httpguts.ValidHeaderFieldValue(c.CacheControl)) {
		return fmt.Errorf("invalid openapi.cacheControl %q", c.CacheControl)
	}
	if c.Info == nil {
		return nil
	}
	if license := c.Info.License; license != nil {
		if license.Name == "" {
			return errors.New("openapi.info.license needs a name")
		}
		if license.Identifier != "" && license.URL != "" {
			return errors.New("openapi.info.license takes an identifier or a url, not both")
		}
	}
	for field, value := range map[string]string{"termsOfService": c.Info.TermsOfService, "contact.url": c.Info.Contact.url(), "license.url": c.Info.License.url()} {
		if value == "" {
			continue
		}
		if parsed, err := url.Parse(value); err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "" {
			return fmt.Errorf("openapi.info.%s must be an http or https URL", field)
		}
	}
	if contact := c.Info.Contact; contact != nil && contact.Email != "" {
		if address, err := mail.ParseAddress(contact.Email); err != nil || address.Address != contact.Email {
			return fmt.Errorf("openapi.info.contact.email %q is not an email address", contact.Email)
		}
	}
	return nil
}

func (c *openAPIContact) url() string {
	if c == nil {
		return ""
	}
	return c.URL
}

func (l *openAPILicense) url() string {
	if l == nil {
		return ""
	}
	return l.URL
}

type operationVisibility string

const (
	visibilityPublic      operationVisibility = "public"
	visibilityUnlisted    operationVisibility = "unlisted"
	visibilityInternal    operationVisibility = "internal"
	visibilityExtension                       = "x-darban-visibility"
	policyExtension                           = "x-darban-policy"
	encodedSlashExtension                     = "x-darban-allow-encoded-slash"
	firstTagOnly                              = "firstOnly"
)

func (v operationVisibility) valid() bool {
	return v == visibilityPublic || v == visibilityUnlisted || v == visibilityInternal
}

func readVisibility(op map[string]any, fallback operationVisibility) (operationVisibility, error) {
	value, exists := op[visibilityExtension]
	if !exists {
		return fallback, nil
	}
	text, ok := value.(string)
	if !ok || !operationVisibility(text).valid() {
		return "", fmt.Errorf("%s must be public, unlisted, or internal", visibilityExtension)
	}
	return operationVisibility(text), nil
}

func readOperationID(op map[string]any) (string, error) {
	value, exists := op["operationId"]
	if !exists {
		return "", nil
	}
	upstream, ok := value.(string)
	if !ok || strings.TrimSpace(upstream) == "" {
		return "", errors.New("operationId must be a non-empty string")
	}
	return upstream, nil
}

// publishedTag is a tag as published, with the contract's own name for it.
type publishedTag struct {
	name, original string
}

func applyTagOptions(operation map[string]any, service string, settings openAPIConfig) ([]publishedTag, error) {
	value := operation["tags"]
	tags, ok := value.([]any)
	if value != nil && !ok {
		return nil, errors.New("tags must be an array of strings")
	}
	if len(tags) == 0 {
		if settings.PopulateEmptyTags {
			operation["tags"] = []string{service}
			return []publishedTag{{service, service}}, nil
		}
		return nil, nil
	}

	parts := strings.Split(service, "-")
	var prefix strings.Builder
	prefix.WriteString(parts[0])
	for _, part := range parts[1:] {
		prefix.WriteString(uppercaseFirst(part))
	}
	servicePrefix := prefix.String()
	published := make([]publishedTag, 0, len(tags))
	for i, tag := range tags {
		name, ok := tag.(string)
		if !ok || strings.TrimSpace(name) == "" {
			return nil, errors.New("each tag must be a non-empty string")
		}
		if i == 0 || settings.PrefixTags != firstTagOnly {
			tags[i] = servicePrefix + uppercaseFirst(name)
		}
		published = append(published, publishedTag{tags[i].(string), name})
	}
	return published, nil
}

func uppercaseFirst(value string) string {
	first, width := utf8.DecodeRuneInString(value)
	return string(unicode.ToUpper(first)) + value[width:]
}

type securityRequirements []map[string][]string

type sourceDoc struct {
	OpenAPI    string                    `json:"openapi"`
	Paths      map[string]map[string]any `json:"paths"`
	Components map[string]map[string]any `json:"components"`
	Security   securityRequirements      `json:"security"`
	// Tags are read for their descriptions only, so any shape is accepted.
	Tags json.RawMessage `json:"tags"`
}

// tagDescription returns the description the contract gives a tag in its
// tags list, if the list has the usual shape.
func (s sourceDoc) tagDescription(name string) string {
	var tags []any
	if json.Unmarshal(s.Tags, &tags) != nil {
		return ""
	}
	for _, value := range tags {
		if tag, ok := value.(map[string]any); ok && tag["name"] == name {
			if description, ok := tag["description"].(string); ok {
				return description
			}
		}
	}
	return ""
}

// tagOverrides holds the display hints a contract gives a tag with
// x-displayName and x-zyno-section. Only valid values are kept.
type tagOverrides struct {
	displayName string
	// section is meaningful when hasSection is set; the empty section is the
	// top level.
	section    string
	hasSection bool
}

var sectionKey = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// tagOverrides returns the valid x-displayName and x-zyno-section of a tag in
// the contract's tags list, and a warning for each invalid value, which is
// dropped.
func (s sourceDoc) tagOverrides(name string) (tagOverrides, []string) {
	var overrides tagOverrides
	var warnings []string
	var tags []any
	if json.Unmarshal(s.Tags, &tags) != nil {
		return overrides, nil
	}
	for _, value := range tags {
		tag, ok := value.(map[string]any)
		if !ok || tag["name"] != name {
			continue
		}
		if raw, present := tag["x-displayName"]; present {
			if display, ok := raw.(string); ok && strings.TrimSpace(display) != "" {
				overrides.displayName = strings.TrimSpace(display)
			} else {
				warnings = append(warnings, fmt.Sprintf("tag %s: x-displayName must be a non-empty string; ignored", name))
			}
		}
		if raw, present := tag["x-zyno-section"]; present {
			if section, ok := raw.(string); ok && (section == "" || sectionKey.MatchString(section)) {
				overrides.section, overrides.hasSection = section, true
			} else {
				warnings = append(warnings, fmt.Sprintf("tag %s: x-zyno-section must match %s or be empty; ignored", name, sectionKey))
			}
		}
		break
	}
	return overrides, warnings
}

type sourceOperation struct {
	service string
	path    string
	// protected reports that the gateway authorizes the operation.
	protected    bool
	visibility   operationVisibility
	operationID  string
	doc          map[string]any
	requirements securityRequirements
	source       *sourceDoc
	// alias is set when the operation is published at an alias.
	alias *routeAlias
	// encodedSlash lists the path parameters marked x-darban-allow-encoded-slash.
	encodedSlash []string
}

type compiledOperation struct {
	key     operationKey
	service string
	// path is the upstream path template. An extra route's may end in /*.
	path string
	// protected reports that the gateway authorizes the operation.
	protected bool
	// alias is set for a route that is an alias.
	alias *routeAlias
	// encodedSlash lists the path parameters that accept an encoded /.
	encodedSlash []string
}

// serviceCounts is what the assembled snapshot does with one service's
// public operation keys, including the rewrites it owns.
type serviceCounts struct {
	routes, documented, denied int
}

type candidate struct {
	contractServices []string
	// unserved lists public prefixes of bound services with no serving contract.
	unserved []string
	denied   []operationKey
	// passthrough lists operations left unselected by their bindings.
	passthrough []operationKey
	routes      []compiledOperation
	extras      []compiledOperation
	// services holds the effective binding of every assembled service.
	services map[string]serviceBinding
	// root is the service with the prefix /, if any, and owners maps each
	// served prefix, and each first segment of the root service, to its
	// service.
	root   string
	owners map[string]string
	// aliasWarnings holds, by owning service, why a rewrite of that service is
	// denied although its target is served, and which tag display hints are
	// dropped as invalid. It never rejects a contract.
	aliasWarnings map[string][]string
	// counts holds, by service, its routed, documented and denied keys.
	counts   map[string]serviceCounts
	specYAML []byte
	specJSON []byte
	revision string
}

var (
	serviceName = regexp.MustCompile("^[a-z][a-z0-9]*(-[a-z0-9]+)*$")
	prefixPath  = regexp.MustCompile("^/[a-z][a-z0-9-]*$")
	docPath     = regexp.MustCompile(`^(/[a-zA-Z0-9_-]+(\.[a-zA-Z0-9_-]+)*)+$`)
	apiVersion  = regexp.MustCompile(`^3\.1\.[0-9]+$`)
	componentID = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
)

func loadBindings(path string, local bool) (upstreamBindings, error) {
	bindings, _, err := readBindings(path, local, true)
	return bindings, err
}

// readBindings loads and validates a bindings file, and returns the SHA-256
// of its content as its revision. readCA also checks that upstreamTLS.caFile
// parses; a reload skips that, since upstreamTLS cannot change at runtime and
// the verifier re-reads the file on its own.
func readBindings(path string, local, readCA bool) (upstreamBindings, string, error) {
	raw, revision, err := readBindingsFile(path)
	if err != nil {
		return upstreamBindings{}, "", err
	}
	bindings, err := parseBindings(raw, path, local, readCA)
	return bindings, revision, err
}

// readBindingsFile reads a bindings file and the SHA-256 of its content.
func readBindingsFile(path string) ([]byte, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), nil
}

func parseBindings(raw []byte, path string, local, readCA bool) (upstreamBindings, error) {
	var bindings upstreamBindings
	if err := decodeJSON(raw, path, &bindings); err != nil {
		return bindings, err
	}
	if !dnsName.MatchString(bindings.Hostname) {
		return bindings, errors.New("hostname required")
	}
	if err := bindings.UpstreamTLS.validate(); err != nil {
		return bindings, err
	}
	if readCA && bindings.UpstreamTLS.CAFile != "" {
		if _, err := loadCAPool(bindings.UpstreamTLS.CAFile); err != nil {
			return bindings, fmt.Errorf("upstreamTLS.caFile: %w", err)
		}
	}
	if bindings.Authz != "" {
		if _, err := upstreamOrigin(bindings.Authz, local); err != nil {
			return bindings, err
		}
	}
	if err := bindings.Authorization.validate(bindings.Authz); err != nil {
		return bindings, err
	}
	if err := bindings.Debug.validate(bindings.Authorization); err != nil {
		return bindings, err
	}
	if err := bindings.validateRequestHeaders(local); err != nil {
		return bindings, err
	}
	if err := bindings.ClientIP.validate(); err != nil {
		return bindings, err
	}
	if err := bindings.AccessLog.validate(bindings.Authorization); err != nil {
		return bindings, err
	}
	for _, header := range bindings.Authorization.ResponseHeaders {
		// Darban removes these before the request leaves, so a projected copy
		// would never arrive. X-Real-IP is set after the identity regardless.
		if canonical := http.CanonicalHeaderKey(header); canonical != "X-Real-Ip" && managedHeader(canonical, bindings) {
			return bindings, fmt.Errorf("authorization.responseHeaders cannot name %q, which Darban manages", header)
		}
	}
	if (!local || bindings.ContractAPIGroup != "") && !dnsName.MatchString(bindings.ContractAPIGroup) {
		return bindings, errors.New("contractAPIGroup must be a DNS name in Kubernetes mode")
	}
	for _, path := range []string{bindings.OpenAPI.YAMLPath, bindings.OpenAPI.JSONPath} {
		if path != "" && !docPath.MatchString(path) {
			return bindings, fmt.Errorf("invalid OpenAPI endpoint path %q", path)
		}
	}
	if bindings.OpenAPI.YAMLPath != "" && bindings.OpenAPI.YAMLPath == bindings.OpenAPI.JSONPath {
		return bindings, errors.New("OpenAPI endpoints need distinct paths")
	}
	switch bindings.OpenAPI.PrefixTags {
	case "", "all", firstTagOnly:
	default:
		return bindings, errors.New("openapi.prefixTags must be firstOnly or all")
	}
	if err := bindings.OpenAPI.validate(); err != nil {
		return bindings, err
	}
	if bindings.DefaultVisibility != nil && !bindings.DefaultVisibility.valid() {
		return bindings, errors.New("defaultVisibility must be public, unlisted, or internal")
	}
	for _, prefix := range bindings.OpenAPI.OmitOperationExtensionPrefixes {
		if !strings.HasPrefix(prefix, "x-") {
			return bindings, fmt.Errorf("invalid OpenAPI extension prefix %q", prefix)
		}
	}
	prefixes := make(map[string]string)
	hosts := make(map[string]string)
	roots := 0
	for _, name := range slices.Sorted(maps.Keys(bindings.Services)) {
		binding := bindings.Services[name]
		if err := binding.validate(name, bindings, local, true); err != nil {
			return bindings, err
		}
		prefix := binding.Prefix
		if prefix == "" {
			prefix = "/" + name
		}
		if prefix == rootPrefix {
			if roots++; roots > 1 {
				return bindings, errors.New("at most one service may have the prefix /")
			}
		}
		if other, exists := prefixes[prefix]; exists {
			return bindings, fmt.Errorf("prefix collision between %q and %q", other, name)
		}
		if reason, reserved := reservedPrefixes(bindings)[prefix]; reserved {
			return bindings, fmt.Errorf("service %q: prefix %s collides with %s", name, prefix, reason)
		}
		if binding.Mount != "" && len(binding.AlternateHosts) > 0 {
			return bindings, fmt.Errorf("service %q: alternateHosts need an upstream without a mount", name)
		}
		prefixes[prefix] = name
		for _, host := range binding.AlternateHosts {
			if other, exists := hosts[host]; exists {
				return bindings, fmt.Errorf("alternate host %q belongs to both %q and %q", host, other, name)
			}
			hosts[host] = name
		}
	}
	return bindings, nil
}

func operationSecurity(doc map[string]any, source sourceDoc) (securityRequirements, error) {
	value, exists := doc["security"]
	if !exists {
		return source.Security, nil
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var requirements securityRequirements
	if err := json.Unmarshal(raw, &requirements); err != nil {
		return nil, err
	}
	return requirements, nil
}

// operationPolicy checks that an operation declares its credential policy:
// non-empty security, or security: [] with x-darban-policy: anonymous. The
// schemes are documentation only. protected reports that the gateway
// authorizes the operation.
func operationPolicy(doc map[string]any, source sourceDoc) (requirements securityRequirements, protected bool, err error) {
	requirements, err = operationSecurity(doc, source)
	if err != nil {
		return nil, false, err
	}
	if len(requirements) == 0 {
		security, explicit := doc["security"].([]any)
		if explicit && len(security) == 0 && doc[policyExtension] == "anonymous" {
			return securityRequirements{}, false, nil
		}
		return nil, false, errors.New("explicit credential policy required")
	}
	if _, hasPolicy := doc[policyExtension]; hasPolicy {
		return nil, false, errors.New("unknown or conflicting gateway policy")
	}
	return requirements, true, nil
}

// Import only components referenced by a published operation. Prefix names
// by service and keep recursive schemas local to the composed document.
func importComponent(service, kind, name string, source sourceDoc, out map[string]map[string]any) (string, error) {
	component, exists := source.Components[kind][name]
	if !exists || !componentID.MatchString(name) {
		return "", fmt.Errorf("unknown component %s/%s", kind, name)
	}
	prefixed := service + "." + name
	if out[kind] == nil {
		out[kind] = make(map[string]any)
	}
	if _, imported := out[kind][prefixed]; imported {
		return prefixed, nil
	}
	out[kind][prefixed] = nil
	expanded, err := importReferences(component, service, source, out)
	if err != nil {
		return "", err
	}
	out[kind][prefixed] = expanded
	return prefixed, nil
}

// nameMaps are the fields whose keys are names, such as property names, and
// whose values are objects to import. A name such as default or $ref is then
// not a keyword.
var nameMaps = []string{"properties", "patternProperties", "$defs", "definitions", "dependentSchemas",
	"responses", "headers", "content", "encoding", "links", "schemas", "requestBodies", "parameters", "securitySchemes"}

func importReferences(value any, service string, source sourceDoc, out map[string]map[string]any) (any, error) {
	return importValue(value, false, service, source, out)
}

func importValue(value any, names bool, service string, source sourceDoc, out map[string]map[string]any) (any, error) {
	switch item := value.(type) {
	case map[string]any:
		copy := make(map[string]any, len(item))
		// hidden lists the properties dropped from the document.
		var hidden []string
		for _, key := range slices.Sorted(maps.Keys(item)) {
			val := item[key]
			if names {
				expanded, err := importValue(val, false, service, source, out)
				if err != nil {
					return nil, err
				}
				copy[key] = expanded
				continue
			}
			switch key {
			case encodedSlashExtension:
				// A routing directive on a parameter, like the operation-level
				// extensions, never published.
				continue
			case visibilityExtension:
				// The marker decides publication; it is never published. A hidden
				// property is dropped before it is imported, so a hidden marker
				// reached here is on a schema the document would publish, which
				// fails closed.
				text, ok := val.(string)
				if !ok || !operationVisibility(text).valid() {
					return nil, fmt.Errorf("%s must be public, unlisted, or internal", visibilityExtension)
				}
				if _, unlisted := out[unlistedOutput]; !unlisted && operationVisibility(text) != visibilityPublic {
					return nil, fmt.Errorf("%s: %s hides only a property's schema; this schema is published elsewhere", visibilityExtension, text)
				}
				continue
			case "properties":
				properties, isMap := val.(map[string]any)
				if !isMap {
					expanded, err := importValue(val, false, service, source, out)
					if err != nil {
						return nil, err
					}
					copy[key] = expanded
					continue
				}
				visible := make(map[string]any, len(properties))
				for _, name := range slices.Sorted(maps.Keys(properties)) {
					drop, err := hiddenSchema(properties[name], source)
					if err != nil {
						return nil, fmt.Errorf("property %q: %w", name, err)
					}
					if drop {
						hidden = append(hidden, name)
					} else {
						visible[name] = properties[name]
					}
				}
				expanded, err := importValue(visible, true, service, source, out)
				if err != nil {
					return nil, err
				}
				copy[key] = expanded
			case "$ref":
				ref, _ := val.(string)
				parts := strings.Split(ref, "/")
				if len(parts) != 4 || parts[0] != "#" || parts[1] != "components" ||
					!slices.Contains([]string{"schemas", "responses", "parameters", "examples", "requestBodies", "headers"}, parts[2]) {
					return nil, fmt.Errorf("unsupported reference %q", ref)
				}
				name, err := importComponent(service, parts[2], parts[3], source, out)
				if err != nil {
					return nil, err
				}
				copy[key] = "#/components/" + parts[2] + "/" + name
			case "$id", "$dynamicRef":
				return nil, fmt.Errorf("unsupported reference feature %q", key)
			case "discriminator":
				expanded, err := importDiscriminator(val, service, source, out)
				if err != nil {
					return nil, err
				}
				copy[key] = expanded
			case "example", "default", "const", "enum", "value":
				// Singular example and schema values, and an Example Object's
				// value, contain data, not references.
				copy[key] = val
			case "examples":
				// A map of Example Objects is a field of names. A list is a
				// schema's example data.
				if _, isMap := val.(map[string]any); !isMap {
					copy[key] = val
					continue
				}
				expanded, err := importValue(val, true, service, source, out)
				if err != nil {
					return nil, err
				}
				copy[key] = expanded
			default:
				_, isMap := val.(map[string]any)
				expanded, err := importValue(val, isMap && slices.Contains(nameMaps, key), service, source, out)
				if err != nil {
					return nil, err
				}
				copy[key] = expanded
			}
		}
		if !names {
			if err := publishHidden(item, copy, hidden, source); err != nil {
				return nil, err
			}
		}
		if !names {
			// A discriminator without a full mapping infers each oneOf or anyOf
			// schema's name. Map them, since importing renames them.
			var candidates []string
			for _, key := range []string{"oneOf", "anyOf"} {
				alternatives, _ := item[key].([]any)
				for _, alternative := range alternatives {
					if ref, ok := alternative.(map[string]any)["$ref"].(string); ok {
						if name, found := strings.CutPrefix(ref, "#/components/schemas/"); found {
							candidates = append(candidates, name)
						}
					}
				}
			}
			if err := mapInferredDiscriminator(item, copy, candidates, service, source, out); err != nil {
				return nil, err
			}
		}
		return copy, nil
	case []any:
		copy := make([]any, 0, len(item))
		for _, element := range item {
			expanded, err := importValue(element, false, service, source, out)
			if err != nil {
				return nil, err
			}
			copy = append(copy, expanded)
		}
		return copy, nil
	default:
		return value, nil
	}
}

// unlistedOutput marks the component map of unlisted operations, which is
// checked but never published, so hidden schemas may be imported into it.
const unlistedOutput = "\x00unlisted"

// schemaChain returns a schema and the schemas it stands for: the component
// schema a $ref names, and the single $ref of an allOf wrapper, followed to
// the end and without cycles.
func schemaChain(value any, source sourceDoc) []map[string]any {
	var chain []map[string]any
	seen := make(map[string]bool)
	for schema, _ := value.(map[string]any); schema != nil; {
		chain = append(chain, schema)
		ref, _ := schema["$ref"].(string)
		if parts, _ := schema["allOf"].([]any); ref == "" && len(parts) == 1 {
			ref, _ = parts[0].(map[string]any)["$ref"].(string)
		}
		name, found := strings.CutPrefix(ref, "#/components/schemas/")
		if !found || seen[name] {
			break
		}
		seen[name] = true
		schema, _ = source.Components["schemas"][name].(map[string]any)
	}
	return chain
}

// hiddenSchema reports whether a property's schema is marked
// x-darban-visibility unlisted or internal: itself, or a schema it stands for
// through references and single-reference allOf wrappers. Such a property is
// not published.
func hiddenSchema(value any, source sourceDoc) (bool, error) {
	hidden := false
	for _, schema := range schemaChain(value, source) {
		marker, marked := schema[visibilityExtension]
		if !marked {
			continue
		}
		text, ok := marker.(string)
		if !ok || !operationVisibility(text).valid() {
			return false, fmt.Errorf("%s must be public, unlisted, or internal", visibilityExtension)
		}
		hidden = hidden || operationVisibility(text) != visibilityPublic
	}
	return hidden, nil
}

// sameInstance are the keywords whose subschemas describe the same object as
// the schema itself, so a property hidden in one is hidden in all of them.
var sameInstance = []string{"allOf", "oneOf", "anyOf", "not", "if", "then", "else"}

// subschemas returns a keyword's subschemas: a list's, or a single one.
func subschemas(value any) []any {
	if list, ok := value.([]any); ok {
		return list
	}
	if value == nil {
		return nil
	}
	return []any{value}
}

// hiddenNames returns the hidden properties of a schema: its own, those of
// the schemas it stands for, and those of its subschemas that describe the
// same object (see sameInstance).
func hiddenNames(value any, source sourceDoc, seen map[string]bool) (map[string]bool, error) {
	names := make(map[string]bool)
	for _, schema := range schemaChain(value, source) {
		properties, _ := schema["properties"].(map[string]any)
		for name, property := range properties {
			hidden, err := hiddenSchema(property, source)
			if err != nil {
				return nil, err
			}
			if hidden {
				names[name] = true
			}
		}
		for _, keyword := range sameInstance {
			for _, part := range subschemas(schema[keyword]) {
				ref, _ := part.(map[string]any)["$ref"].(string)
				if ref != "" {
					if seen[ref] {
						continue
					}
					seen[ref] = true
				}
				more, err := hiddenNames(part, source, seen)
				if err != nil {
					return nil, err
				}
				maps.Copy(names, more)
			}
		}
	}
	return names, nil
}

// containsHidden reports whether a schema has a hidden property at any
// depth, so that an example or default of it would publish its value.
func containsHidden(value any, source sourceDoc, seen map[string]bool) (bool, error) {
	for _, schema := range schemaChain(value, source) {
		var parts []any
		properties, _ := schema["properties"].(map[string]any)
		for _, property := range properties {
			hidden, err := hiddenSchema(property, source)
			if err != nil || hidden {
				return hidden, err
			}
			parts = append(parts, property)
		}
		for _, keyword := range []string{"patternProperties", "dependentSchemas", "$defs"} {
			named, _ := schema[keyword].(map[string]any)
			for _, part := range named {
				parts = append(parts, part)
			}
		}
		for _, keyword := range append([]string{"items", "prefixItems", "additionalProperties", "unevaluatedProperties", "contains"}, sameInstance...) {
			parts = append(parts, subschemas(schema[keyword])...)
		}
		for _, part := range parts {
			ref, _ := part.(map[string]any)["$ref"].(string)
			if ref != "" {
				if seen[ref] {
					continue
				}
				seen[ref] = true
			}
			if hidden, err := containsHidden(part, source, seen); err != nil || hidden {
				return hidden, err
			}
		}
	}
	return false, nil
}

// hiddenMention returns a hidden name a schema still refers to by name:
// required, dependentRequired, dependentSchemas, propertyNames.enum or its
// discriminator's propertyName.
func hiddenMention(schema map[string]any, names map[string]bool) string {
	listed := func(value any) string {
		list, _ := value.([]any)
		for _, item := range list {
			if text, ok := item.(string); ok && names[text] {
				return text
			}
		}
		return ""
	}
	if name := listed(schema["required"]); name != "" {
		return name
	}
	for _, keyword := range []string{"dependentRequired", "dependentSchemas"} {
		named, _ := schema[keyword].(map[string]any)
		for key, value := range named {
			if names[key] {
				return key
			}
			if name := listed(value); keyword == "dependentRequired" && name != "" {
				return name
			}
		}
	}
	if propertyNames, ok := schema["propertyNames"].(map[string]any); ok {
		if name := listed(propertyNames["enum"]); name != "" {
			return name
		}
	}
	if discriminator, ok := schema["discriminator"].(map[string]any); ok {
		if name, _ := discriminator["propertyName"].(string); names[name] {
			return name
		}
	}
	return ""
}

// stripHidden removes hidden names from an imported schema's required,
// dependentRequired, dependentSchemas and propertyNames.enum.
func stripHidden(schema map[string]any, names map[string]bool) {
	unlisted := func(value any) any {
		list, ok := value.([]any)
		if !ok {
			return value
		}
		return slices.DeleteFunc(list, func(item any) bool {
			text, ok := item.(string)
			return ok && names[text]
		})
	}
	if _, ok := schema["required"]; ok {
		schema["required"] = unlisted(schema["required"])
	}
	for _, keyword := range []string{"dependentRequired", "dependentSchemas"} {
		named, _ := schema[keyword].(map[string]any)
		for key := range named {
			if names[key] {
				delete(named, key)
			} else if keyword == "dependentRequired" {
				named[key] = unlisted(named[key])
			}
		}
	}
	if propertyNames, ok := schema["propertyNames"].(map[string]any); ok {
		if _, ok := propertyNames["enum"]; ok {
			propertyNames["enum"] = unlisted(propertyNames["enum"])
		}
	}
}

// scrubHidden removes the hidden names from an imported schema and from its
// inline subschemas of the same object, at any depth. A referenced one cannot
// change for this use alone, so one that still names a hidden property, like
// a discriminator on one, rejects the contract.
func scrubHidden(source, imported map[string]any, names map[string]bool, doc sourceDoc, seen map[string]bool) error {
	if _, reference := source["$ref"]; reference {
		// The referenced schema removes its own hidden names when it is
		// imported; only those hidden around it are a problem.
		ref, _ := source["$ref"].(string)
		if seen[ref] {
			return nil
		}
		seen[ref] = true
		chain := schemaChain(source, doc)
		own, err := hiddenNames(chain[len(chain)-1], doc, make(map[string]bool))
		if err != nil {
			return err
		}
		outside := make(map[string]bool, len(names))
		for name := range names {
			if !own[name] {
				outside[name] = true
			}
		}
		if len(outside) == 0 {
			return nil
		}
		for _, schema := range chain[1:] {
			if name := hiddenMention(schema, outside); name != "" {
				return fmt.Errorf("a referenced schema refers to the hidden property %q", name)
			}
		}
		return scrubHidden(chain[len(chain)-1], nil, outside, doc, seen)
	}
	if imported != nil {
		stripHidden(imported, names)
	}
	check := source
	if imported != nil {
		check = imported
	}
	if name := hiddenMention(check, names); name != "" {
		return fmt.Errorf("the schema refers to the hidden property %q", name)
	}
	for _, keyword := range sameInstance {
		sourceParts := subschemas(source[keyword])
		var importedParts []any
		if imported != nil {
			importedParts = subschemas(imported[keyword])
		}
		for i, part := range sourceParts {
			sourcePart, _ := part.(map[string]any)
			var importedPart map[string]any
			if i < len(importedParts) {
				importedPart, _ = importedParts[i].(map[string]any)
			}
			if sourcePart == nil {
				continue
			}
			if err := scrubHidden(sourcePart, importedPart, names, doc, seen); err != nil {
				return err
			}
		}
	}
	return nil
}

// publishHidden removes hidden property names from what refers to them in
// an imported schema or media type (see scrubHidden), and from a media
// type's encoding. A schema with a hidden property at any depth cannot carry
// an example or default, nor can a media type, parameter or header whose
// schema has one, since those publish the hidden values.
func publishHidden(source, imported map[string]any, own []string, doc sourceDoc) error {
	if schema, ok := source["schema"]; ok {
		_, example := source["example"]
		_, examples := source["examples"]
		if example || examples {
			if hidden, err := containsHidden(schema, doc, make(map[string]bool)); err != nil || hidden {
				return cmp.Or(err, errors.New("an example of a schema with hidden properties would publish them"))
			}
		}
		if encoding, ok := imported["encoding"].(map[string]any); ok {
			hidden, err := hiddenNames(schema, doc, make(map[string]bool))
			if err != nil {
				return err
			}
			for name := range hidden {
				delete(encoding, name)
			}
		}
	}
	for _, keyword := range []string{"example", "examples", "default"} {
		if _, present := source[keyword]; present {
			if hidden, err := containsHidden(source, doc, make(map[string]bool)); err != nil || hidden {
				return cmp.Or(err, fmt.Errorf("the %s of a schema with hidden properties would publish them", keyword))
			}
		}
	}
	names, err := hiddenNames(source, doc, make(map[string]bool))
	if err != nil {
		return err
	}
	for _, name := range own {
		names[name] = true
	}
	if len(names) == 0 {
		return nil
	}
	return scrubHidden(source, imported, names, doc, make(map[string]bool))
}

// discriminatorObject returns a Discriminator Object: a string propertyName,
// an optional mapping of strings, and x- extensions.
func discriminatorObject(value any) (map[string]any, bool) {
	object, ok := value.(map[string]any)
	if _, named := object["propertyName"].(string); !ok || !named {
		return nil, false
	}
	for key, field := range object {
		switch {
		case key == "propertyName" || strings.HasPrefix(key, "x-"):
		case key == "mapping":
			mapping, ok := field.(map[string]any)
			if !ok {
				return nil, false
			}
			for _, target := range mapping {
				if _, ok := target.(string); !ok {
					return nil, false
				}
			}
		default:
			return nil, false
		}
	}
	return object, true
}

// mappedSchema returns the schema name a discriminator mapping value names.
func mappedSchema(target string) (string, bool) {
	name, _ := strings.CutPrefix(target, "#/components/schemas/")
	return name, componentID.MatchString(name)
}

// importDiscriminator imports the schemas a Discriminator Object maps to and
// renames its mapping values like a $ref. A mapping value is a schema
// reference or a bare schema name, and keeps its form. A property named
// discriminator is imported as a name (see nameMaps), so any other value here
// is a malformed discriminator.
func importDiscriminator(value any, service string, source sourceDoc, out map[string]map[string]any) (any, error) {
	object, ok := discriminatorObject(value)
	if !ok {
		return nil, errors.New("a discriminator needs a string propertyName, an optional mapping of strings and x- extensions only")
	}
	imported := make(map[string]any, len(object))
	for _, key := range slices.Sorted(maps.Keys(object)) {
		switch {
		case key == "propertyName":
			imported[key] = object[key]
		case key == "mapping":
			mapping := object[key].(map[string]any)
			renamed := make(map[string]any, len(mapping))
			for _, value := range slices.Sorted(maps.Keys(mapping)) {
				target := mapping[value].(string)
				name, valid := mappedSchema(target)
				if !valid {
					return nil, fmt.Errorf("unsupported discriminator mapping %q", target)
				}
				prefixed, err := importComponent(service, "schemas", name, source, out)
				if err != nil {
					return nil, err
				}
				if strings.HasPrefix(target, "#/") {
					prefixed = "#/components/schemas/" + prefixed
				}
				renamed[value] = prefixed
			}
			imported[key] = renamed
		default:
			expanded, err := importReferences(object[key], service, source, out)
			if err != nil {
				return nil, err
			}
			imported[key] = expanded
		}
	}
	return imported, nil
}

// mapInferredDiscriminator adds a mapping entry for each candidate schema the
// discriminator of the source schema would name implicitly: one that no
// mapping value targets and no mapping key already claims. The entry keeps
// the original name as the value and targets the renamed schema.
func mapInferredDiscriminator(source any, imported any, candidates []string, service string, doc sourceDoc, out map[string]map[string]any) error {
	original, _ := source.(map[string]any)
	discriminator, ok := discriminatorObject(original["discriminator"])
	copy, _ := imported.(map[string]any)
	if !ok || copy == nil || len(candidates) == 0 {
		return nil
	}
	explicit, _ := discriminator["mapping"].(map[string]any)
	covered := make(map[string]bool, len(explicit))
	for _, target := range explicit {
		if name, valid := mappedSchema(target.(string)); valid {
			covered[name] = true
		}
	}
	result, _ := copy["discriminator"].(map[string]any)
	mapping, _ := result["mapping"].(map[string]any)
	added := false
	for _, name := range candidates {
		if _, claimed := explicit[name]; claimed || covered[name] {
			continue
		}
		prefixed, err := importComponent(service, "schemas", name, doc, out)
		if err != nil {
			return err
		}
		if mapping == nil {
			mapping = make(map[string]any)
		}
		mapping[name] = "#/components/schemas/" + prefixed
		covered[name], added = true, true
	}
	if added {
		result["mapping"] = mapping
	}
	return nil
}

// mapImportedExtenders maps, for each imported base schema of a service whose
// discriminator has no oneOf or anyOf, the imported schemas that extend it
// with allOf. Their inferred names change with renaming. It runs after the
// import so it adds no schema that no operation references.
func mapImportedExtenders(service string, source sourceDoc, out map[string]map[string]any) error {
	schemas := source.Components["schemas"]
	imported := func(name string) bool {
		_, ok := out["schemas"][service+"."+name]
		return ok
	}
	extenders := make(map[string][]string)
	for _, name := range slices.Sorted(maps.Keys(schemas)) {
		schema, _ := schemas[name].(map[string]any)
		parts, _ := schema["allOf"].([]any)
		for _, part := range parts {
			ref, _ := part.(map[string]any)["$ref"].(string)
			if base, ok := strings.CutPrefix(ref, "#/components/schemas/"); ok && imported(name) {
				extenders[base] = append(extenders[base], name)
			}
		}
	}
	for _, base := range slices.Sorted(maps.Keys(extenders)) {
		schema, _ := schemas[base].(map[string]any)
		if !imported(base) || schema["oneOf"] != nil || schema["anyOf"] != nil {
			continue
		}
		if err := mapInferredDiscriminator(schema, out["schemas"][service+"."+base], extenders[base], service, source, out); err != nil {
			return err
		}
	}
	return nil
}

func parseOpenAPI(openAPI string) (sourceDoc, error) {
	var source sourceDoc
	raw, err := yaml.YAMLToJSONStrict([]byte(openAPI))
	if err != nil || json.Unmarshal(raw, &source) != nil {
		return source, errors.New("invalid OpenAPI YAML")
	}
	if !apiVersion.MatchString(source.OpenAPI) || source.Paths == nil {
		return source, errors.New("expected an OpenAPI 3.1 document with paths")
	}
	return source, nil
}

// readOperations validates a contract's operations and collects them by public
// key: the routable ones in native, the internal ones in denied, and in
// passthrough those the binding's operations leave unselected, so a selected
// template cannot capture their paths.
//
// readEncodedSlash returns the sorted names of the path parameters an
// operation marks with x-darban-allow-encoded-slash: true, in its own or its
// path item's parameters (inline or by a reference to components). The marker
// must be a boolean, on an in: path parameter that names a whole {name}
// segment of the operation's path, so never a wildcard.
func readEncodedSlash(path string, source sourceDoc, lists ...any) ([]string, error) {
	var names []string
	for _, list := range lists {
		parameters, _ := list.([]any)
		for _, value := range parameters {
			parameter, _ := value.(map[string]any)
			if ref, ok := parameter["$ref"].(string); ok {
				if name, found := strings.CutPrefix(ref, "#/components/parameters/"); found {
					parameter, _ = source.Components["parameters"][name].(map[string]any)
				}
			}
			marker, marked := parameter[encodedSlashExtension]
			if !marked {
				continue
			}
			allowed, ok := marker.(bool)
			if !ok {
				return nil, fmt.Errorf("%s must be a boolean", encodedSlashExtension)
			}
			if location, _ := parameter["in"].(string); location != "path" {
				return nil, fmt.Errorf("%s is allowed only on a path parameter", encodedSlashExtension)
			}
			name, _ := parameter["name"].(string)
			if !slices.Contains(templateParameters(path), name) {
				return nil, fmt.Errorf("%s on parameter %q: the path has no {%s} segment (a wildcard cannot take it)", encodedSlashExtension, name, name)
			}
			if allowed && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	return names, nil
}

// aliases collects each operation's x-darban-aliases, under the prefix.
func readOperations(service string, source sourceDoc, binding serviceBinding, fallback operationVisibility, bindings upstreamBindings, native map[operationKey]sourceOperation, aliases map[operationKey]aliasTarget, denied, passthrough *[]operationKey) error {
	selected := make(map[operationKey]bool, len(binding.Operations))
	for _, operation := range binding.Operations {
		key := operationKey{operation.Method, operation.Path}
		if selected[key] {
			return fmt.Errorf("duplicate operation selection %s %s", key.method, key.path)
		}
		selected[key] = true
	}
	matched := 0
	// shapes holds the first path of each method and path shape.
	shapes := make(map[operationKey]string)
	for _, path := range slices.Sorted(maps.Keys(source.Paths)) {
		item := source.Paths[path]
		for _, key := range slices.Sorted(maps.Keys(item)) {
			value := item[key]
			excluded := len(selected) != 0 && !selected[operationKey{key, path}]
			if key == "parameters" || key == "servers" || key == "summary" || key == "description" || strings.HasPrefix(key, "x-") {
				continue
			}
			if !slices.Contains([]string{"get", "post", "put", "patch", "delete", "head", "options", "trace"}, key) {
				return fmt.Errorf("unsupported path item field %q", key)
			}
			op, ok := value.(map[string]any)
			if !ok {
				return fmt.Errorf("invalid operation %s %s", key, path)
			}
			visibility, err := readVisibility(op, fallback)
			if err != nil {
				return fmt.Errorf("%s %s: %w", key, path, err)
			}
			// Deny an internal operation whatever its path, even one that is not a
			// valid template, such as /items{batch} or /items:batch, so no other
			// template can capture it.
			if visibility == visibilityInternal {
				if suffix, ok := strings.CutPrefix(path, binding.Mount); ok && strings.HasPrefix(suffix, "/") {
					*denied = append(*denied, operationKey{strings.ToUpper(key), binding.join(suffix)})
				}
			}
			publicPath, mapped := binding.publicPath(path)
			if mapped {
				shape := operationKey{strings.ToUpper(key), pathShape(path)}
				if other, exists := shapes[shape]; exists {
					return fmt.Errorf("%s %s and %s %s have the same path shape", key, other, key, path)
				}
				shapes[shape] = path
			}
			declared, err := readAliases(op)
			if err != nil {
				return fmt.Errorf("%s %s: %w", key, path, err)
			}
			if len(declared) > 0 && !mapped {
				return fmt.Errorf("%s %s: %s needs an operation path under the mount", key, path, aliasesExtension)
			}
			for _, alias := range declared {
				if !templatePath(alias.Path) || !slices.Equal(templateParameters(alias.Path), templateParameters(path)) {
					return fmt.Errorf("%s %s: alias path %q must be an operation path with the operation's parameter names", key, path, alias.Path)
				}
				options, err := parseAliasOptions(alias.Visibility, alias.Deprecated, alias.Sunset)
				if err != nil {
					return fmt.Errorf("%s %s: %w", key, path, err)
				}
				from := operationKey{strings.ToUpper(key), binding.join(alias.Path)}
				if _, exists := aliases[from]; exists {
					return fmt.Errorf("duplicate alias %s %s", from.method, from.path)
				}
				aliases[from] = aliasTarget{key: operationKey{strings.ToUpper(key), path}, service: service, aliasOptions: options, unselected: excluded}
			}
			if excluded {
				// Like an internal operation, an unselected one counts as written,
				// even when its path is not a valid template.
				if suffix, ok := strings.CutPrefix(path, binding.Mount); ok && strings.HasPrefix(suffix, "/") && visibility != visibilityInternal {
					*passthrough = append(*passthrough, operationKey{strings.ToUpper(key), binding.join(suffix)})
				}
				continue
			}
			matched++
			if !mapped {
				if visibility == visibilityInternal {
					continue
				}
				return fmt.Errorf("invalid or unmapped public path %q: each segment must be a literal or a whole {name}", path)
			}
			publicKey := operationKey{strings.ToUpper(key), publicPath}
			if visibility == visibilityInternal {
				native[publicKey] = sourceOperation{visibility: visibilityInternal}
				continue
			}
			requirements, protected, err := operationPolicy(op, source)
			if err != nil {
				return fmt.Errorf("%s %s: %w", key, path, err)
			}
			if protected && !binding.BackendAuth && bindings.requireAuthz && bindings.Authz == "" {
				return fmt.Errorf("%s %s: authorizes at the gateway, which needs authz (or set backendAuth)", key, path)
			}
			if _, exists := op["callbacks"]; exists {
				return errors.New("callbacks require explicit public URL handling")
			}
			if responses, ok := op["responses"].(map[string]any); !ok || len(responses) == 0 {
				return fmt.Errorf("responses required for %s %s", key, path)
			}
			operationID, err := readOperationID(op)
			if err != nil {
				return fmt.Errorf("%s %s: %w", key, path, err)
			}
			// Preserve path-item parameters wherever the operation can be published,
			// including at an alias. Operation-level declarations override them.
			contract := make(map[string]any)
			for _, field := range []string{"summary", "description"} {
				if val, exists := item[field]; exists {
					contract[field] = val
				}
			}
			for field, val := range op {
				switch field {
				case "servers", "security", "operationId", visibilityExtension, policyExtension, aliasesExtension:
				default:
					if !slices.ContainsFunc(bindings.OpenAPI.OmitOperationExtensionPrefixes, func(prefix string) bool {
						return strings.HasPrefix(field, prefix)
					}) {
						contract[field] = val
					}
				}
			}
			if parameters, exists := item["parameters"]; exists {
				if _, overridden := op["parameters"]; overridden {
					return errors.New("mixed path and operation parameters require merge support")
				}
				contract["parameters"] = parameters
			}
			encodedSlash, err := readEncodedSlash(path, source, item["parameters"], op["parameters"])
			if err != nil {
				return fmt.Errorf("%s %s: %w", key, path, err)
			}
			native[publicKey] = sourceOperation{
				encodedSlash: encodedSlash,
				service:      service,
				path:         path,
				protected:    protected,
				visibility:   visibility,
				operationID:  operationID,
				doc:          contract,
				requirements: requirements,
				source:       &source,
			}
		}
	}
	if len(selected) != 0 && matched != len(selected) {
		return errors.New("selected operations are missing")
	}
	return nil
}

// aliasTarget is an alias destination, from spec.rewrites (rewrite) or from
// an operation's x-darban-aliases. key.path is the target's upstream path;
// assemble maps it to a public path with the binding the target is actually
// served with.
type aliasTarget struct {
	key     operationKey
	service string
	aliasOptions
	rewrite bool
	// unselected marks an alias of an operation the binding's operations
	// leave out. It is refused like that operation.
	unselected bool
}

// routeAlias describes a routed alias: its owner's service and its public
// template, the canonical public template it stands for, and what its
// responses announce. derived marks the OPTIONS alias that follows an alias
// whose target has an OPTIONS operation.
type routeAlias struct {
	owner     string
	key       operationKey
	successor string
	aliasOptions
	rewrite, derived bool
}

// serviceUnit is one service's contract after per-service validation. It is
// the unit of isolation: the compiler keeps, replaces or drops whole units.
type serviceUnit struct {
	// reg is the contract the unit was compiled from, so that new bindings
	// can compile it again. binding is the effective binding it was compiled
	// with.
	reg           registration
	binding       serviceBinding
	digest        [sha256.Size]byte
	openAPIDigest [sha256.Size]byte
	native        map[operationKey]sourceOperation
	aliases       map[operationKey]aliasTarget
	// unselectedAliases are the aliases of operations the binding's
	// operations leave out, refused like them, for the report.
	unselectedAliases map[operationKey]aliasTarget
	denied            []operationKey
	passthrough       []operationKey
	extras            []compiledOperation
	// segments lists the first path segments a root service's routes use,
	// which it owns like a prefix.
	segments []string
}

const (
	servingCurrent  = "current"
	servingLastGood = "last-good"
	servingNone     = "none"
)

// Service states reported in /status.
const (
	stateServing         = "serving"
	stateServingLastGood = "serving_last_good"
	stateNotInstalled    = "not_installed"
	stateClosed          = "closed"
	stateDisabled        = "disabled"
)

type serviceOutcome struct {
	serving   string
	rejection string
	missing   bool
	// state and reason are set by the reconciler.
	state  string
	reason string
	// warnings describe rewrites denied although their target is served, and
	// tag display hints dropped as invalid. -check-contract fails on them, so
	// a bad hint is caught in the service's CI.
	warnings []string
	// publish and enabled are the service's effective binding settings.
	publish bool
	enabled bool
	counts  serviceCounts
	// segments are a root service's first path segments.
	segments []string
	// extras are the service's extra routes, public and upstream paths.
	extras []compiledOperation
}

// compileReport describes what compile did with each service. accepted holds
// the units that are serving and becomes the next call's lastGood.
type compileReport struct {
	// overrides describes where a contract overrides its bindings entry.
	overrides map[string]string
	services  map[string]serviceOutcome
	accepted  map[string]*serviceUnit
	// dropped describes each last-good unit that no longer compiles with the
	// bindings, which the service lost.
	dropped map[string]string
	// rootCollisions holds, by service, why a root contract is rejected or
	// dropped because a bindings entry claims one of its segments.
	rootCollisions map[string]string
}

// lostRoot describes a root service that has no accepted contract because a
// bindings entry claims one of its segments, or is empty.
func (r compileReport) lostRoot() string {
	for _, name := range slices.Sorted(maps.Keys(r.rootCollisions)) {
		if r.accepted[name] == nil {
			return r.rootCollisions[name]
		}
	}
	return ""
}

// registrationDigest identifies everything a compiled unit depends on: the
// contract, its effective binding and the global bindings. Rewrite
// destinations are resolved against the served target binding in assemble,
// so they are not part of it.
func registrationDigest(reg registration, binding serviceBinding, bindings upstreamBindings) [sha256.Size]byte {
	hash := sha256.New()
	visibility := "-"
	if reg.defaultVisibility != nil {
		visibility = string(*reg.defaultVisibility)
	}
	fmt.Fprintf(hash, "%q %q %q %q", reg.serviceName, reg.openAPI, reg.rewrites, visibility)
	encoded, _ := json.Marshal(binding)
	fmt.Fprintf(hash, " %s", encoded)
	global := bindings
	global.Services = nil
	encoded, _ = json.Marshal(global)
	fmt.Fprintf(hash, " %s", encoded)
	if binding.root() {
		// A root service's segments are checked against the other services'
		// prefixes, which change with the bindings.
		for _, segment := range slices.Sorted(maps.Keys(bindings.claims)) {
			fmt.Fprintf(hash, " claim %s %s", segment, bindings.claims[segment].service)
		}
	}
	var digest [sha256.Size]byte
	copy(digest[:], hash.Sum(nil))
	return digest
}

func compileService(reg registration, binding serviceBinding, bindings upstreamBindings, defaultVisibility operationVisibility) (*serviceUnit, error) {
	fallback := defaultVisibility
	if reg.defaultVisibility != nil {
		if !reg.defaultVisibility.valid() {
			return nil, errors.New("defaultVisibility must be public, unlisted, or internal")
		}
		fallback = *reg.defaultVisibility
	}
	source, err := parseOpenAPI(reg.openAPI)
	if err != nil {
		return nil, err
	}
	var rules []rewriteRule
	if err := yaml.UnmarshalStrict([]byte(reg.rewrites), &rules); err != nil || rules == nil {
		return nil, errors.New("requires a rewrites list")
	}
	unit := &serviceUnit{
		reg:           reg,
		binding:       binding,
		digest:        registrationDigest(reg, binding, bindings),
		openAPIDigest: sha256.Sum256([]byte(reg.openAPI)),
		native:        make(map[operationKey]sourceOperation),
		aliases:       make(map[operationKey]aliasTarget),
	}
	if err := readOperations(reg.serviceName, source, binding, fallback, bindings, unit.native, unit.aliases, &unit.denied, &unit.passthrough); err != nil {
		return nil, err
	}
	if !binding.published() {
		for key, op := range unit.native {
			if op.visibility == visibilityPublic {
				op.visibility = visibilityUnlisted
				unit.native[key] = op
			}
		}
	}
	rewritten := make(map[operationKey]bool)
	for _, extra := range binding.ExtraRoutes {
		base, subtree := strings.CutSuffix(extra.Path, "/*")
		public, _ := binding.publicPath(base)
		if subtree {
			public, base = public+"/*", base+"/*"
		}
		if extra.From != "" {
			if !binding.owns(extra.From) {
				return nil, fmt.Errorf("extra route %s %s: from %s is outside the prefix %s", extra.Method, extra.Path, extra.From, binding.Prefix)
			}
			public = extra.From
			rewritten[operationKey{extra.Method, public}] = true
		}
		unit.extras = append(unit.extras, compiledOperation{operationKey{extra.Method, public}, reg.serviceName, base, extra.Auth == extraAuthGateway, nil, nil})
	}
	for _, rule := range rules {
		from := operationKey{rule.From.Method, rule.From.Path}
		// A rewrite into a service that is not served, or not known at all, is
		// denied when the units are assembled. Rejecting it here would let one
		// service's contract deletion take another service offline.
		if !serviceName.MatchString(rule.To.ServiceName) || !templatePath(rule.To.Path) || !binding.owns(from.path) ||
			!templatePath(from.path) {
			return nil, errors.New("rewrite outside its registered service bindings")
		}
		if !slices.Contains(rewriteMethods, from.method) {
			return nil, fmt.Errorf("rewrite %s %s: method must be one of %s", from.method, from.path, strings.Join(rewriteMethods, ", "))
		}
		if !slices.Equal(templateParameters(from.path), templateParameters(rule.To.Path)) {
			return nil, fmt.Errorf("rewrite %s %s: from and to must have the same parameter names", from.method, from.path)
		}
		options, err := parseAliasOptions(rule.Visibility, rule.Deprecated, rule.Sunset)
		if err != nil {
			return nil, fmt.Errorf("rewrite %s %s: %w", from.method, from.path, err)
		}
		if _, exists := unit.aliases[from]; exists {
			return nil, fmt.Errorf("duplicate rewrite or alias for %s %s", from.method, from.path)
		}
		unit.aliases[from] = aliasTarget{operationKey{from.method, rule.To.Path}, rule.To.ServiceName, options, true, false}
	}
	if err := checkAliasShapes(unit); err != nil {
		return nil, err
	}
	if err := checkRewrittenExtras(unit, rewritten); err != nil {
		return nil, err
	}
	for from, alias := range unit.aliases {
		if alias.unselected {
			unit.passthrough = append(unit.passthrough, from)
			if unit.unselectedAliases == nil {
				unit.unselectedAliases = make(map[operationKey]aliasTarget)
			}
			unit.unselectedAliases[from] = alias
			delete(unit.aliases, from)
		}
	}
	if binding.root() {
		if unit.segments, err = rootSegments(unit, bindings); err != nil {
			return nil, err
		}
	}
	return unit, nil
}

// maxRootSegments bounds a root service's segments, since a cookie for a
// path outside them is set once for each.
const maxRootSegments = 16

// rootSegments returns the first path segments of every route of a root
// service: its operations (internal and unselected ones included), aliases
// and extra routes. Each must be a literal, so the service cannot capture
// another service's prefix, and none may be reserved by the bindings.
func rootSegments(unit *serviceUnit, bindings upstreamBindings) ([]string, error) {
	segments := make(map[string]bool)
	// Routed paths are operation paths, so their first segment is a literal
	// or a parameter. Denied and unselected ones are taken as written: any
	// first segment without a template, such as items:batch, and / itself,
	// which no route can reach, are fine.
	add := func(key operationKey, routed bool) error {
		segment := routePrefix(key.path)
		switch {
		case !routed && key.path == "/":
			return nil
		case strings.Contains(segment, "{") || routed && !pathSegment.MatchString(segment[1:]):
			return fmt.Errorf("%s %s: a service with the prefix / needs a literal first path segment", key.method, key.path)
		}
		segments[segment] = true
		return nil
	}
	routed := slices.Collect(maps.Keys(unit.native))
	routed = append(routed, slices.Collect(maps.Keys(unit.aliases))...)
	for _, extra := range unit.extras {
		routed = append(routed, extra.key)
	}
	slices.SortFunc(routed, compareOperationKeys)
	for _, key := range routed {
		if err := add(key, unit.native[key].visibility != visibilityInternal); err != nil {
			return nil, err
		}
	}
	written := append(slices.Clone(unit.denied), unit.passthrough...)
	slices.SortFunc(written, compareOperationKeys)
	for _, key := range written {
		if err := add(key, false); err != nil {
			return nil, err
		}
	}
	sorted := slices.Sorted(maps.Keys(segments))
	if len(sorted) > maxRootSegments {
		return nil, fmt.Errorf("a service with the prefix / may own at most %d first path segments, not %d", maxRootSegments, len(sorted))
	}
	for _, segment := range sorted {
		if claim, taken := bindings.claims[segment]; taken {
			err := fmt.Errorf("path segment %s collides with %s", segment, claim.reason)
			if claim.service != "" {
				return nil, &rootCollisionError{fmt.Errorf("%w; move those routes out of the root contract before that bindings entry claims it", err)}
			}
			return nil, err
		}
	}
	return sorted, nil
}

// rootCollisionError is a root contract rejected because a bindings entry
// claims one of its segments. A gateway that would lose its root service to
// it stays unready (see reconciler.ready) or refuses the bindings.
type rootCollisionError struct{ error }

func (e *rootCollisionError) Unwrap() error { return e.error }

var rewriteMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"}

// checkAliasShapes rejects an alias whose method and path shape is that of
// another alias, an operation, internal and unselected ones included, or an
// extra route of the service, so no two routes of one shape compete for a
// path. Templates of other shapes can still match one path, as for any
// operations: the matcher decides, and serve matches an alias's successor
// path again, so an alias serves only its own target.
// A rewrite of one of the service's own operations, at exactly its path,
// replaces it, as rewrites always have.
func checkAliasShapes(unit *serviceUnit) error {
	shapes := make(map[operationKey]operationKey)
	add := func(key operationKey) {
		shape := operationKey{key.method, pathShape(key.path)}
		if _, taken := shapes[shape]; !taken {
			shapes[shape] = key
		}
	}
	for key := range unit.native {
		add(key)
	}
	for _, key := range unit.denied {
		add(key)
	}
	for _, key := range unit.passthrough {
		add(key)
	}
	for _, extra := range unit.extras {
		add(extra.key)
	}
	aliases := slices.SortedFunc(maps.Keys(unit.aliases), compareOperationKeys)
	for _, from := range aliases {
		other, taken := shapes[operationKey{from.method, pathShape(from.path)}]
		_, native := unit.native[from]
		replaces := unit.aliases[from].rewrite && other == from && (native || slices.Contains(unit.passthrough, from))
		if taken && !replaces {
			return fmt.Errorf("alias %s %s has the same path shape as the route %s %s", from.method, from.path, other.method, other.path)
		}
	}
	seen := make(map[operationKey]operationKey, len(aliases))
	for _, from := range aliases {
		shape := operationKey{from.method, pathShape(from.path)}
		if other, taken := seen[shape]; taken {
			return fmt.Errorf("aliases %s %s and %s %s have the same path shape", other.method, other.path, from.method, from.path)
		}
		seen[shape] = from
	}
	return nil
}

// checkRewrittenExtras rejects an extra route with its own public path (From)
// whose method and path shape is that of any operation, internal and
// unselected ones included, alias or other extra route, as for aliases. An
// extra route without one keeps today's rule: an operation of the same shape
// keeps its path.
func checkRewrittenExtras(unit *serviceUnit, rewritten map[operationKey]bool) error {
	if len(rewritten) == 0 {
		return nil
	}
	others := slices.Collect(maps.Keys(unit.native))
	others = append(others, unit.denied...)
	others = append(others, unit.passthrough...)
	others = append(others, slices.Collect(maps.Keys(unit.aliases))...)
	for _, extra := range unit.extras {
		others = append(others, extra.key)
	}
	for _, key := range slices.SortedFunc(maps.Keys(rewritten), compareOperationKeys) {
		shape := pathShape(key.path)
		seen := false
		for _, other := range others {
			if other.method != key.method || pathShape(other.path) != shape {
				continue
			}
			// The route itself is listed once among the extra routes.
			if other == key && !seen && slices.ContainsFunc(unit.extras, func(e compiledOperation) bool { return e.key == key }) {
				seen = true
				continue
			}
			return fmt.Errorf("extra route %s %s has the same path shape as the route %s %s", key.method, key.path, other.method, other.path)
		}
	}
	return nil
}

// compile builds one candidate from per-service contracts. Every contract is a
// candidate: its effective binding comes from the contract, with the bindings
// entry as the fallback. A service whose contract is invalid, resolves to no
// upstream or conflicts with another service is isolated: it keeps its entry
// in lastGood when it has one, and is otherwise omitted. Other services are
// unaffected.
func compile(regs []registration, bindings upstreamBindings, lastGood map[string]*serviceUnit) (candidate, compileReport) {
	defaultVisibility := visibilityPublic
	if bindings.DefaultVisibility != nil {
		defaultVisibility = *bindings.DefaultVisibility
	}
	bindings.claims = bindingClaims(bindings)
	report := compileReport{services: make(map[string]serviceOutcome), overrides: make(map[string]string)}
	sorted := slices.SortedStableFunc(slices.Values(regs), func(a, b registration) int {
		return strings.Compare(a.serviceName, b.serviceName)
	})
	count := make(map[string]int, len(sorted))
	created := make(map[string]time.Time, len(sorted))
	for _, reg := range sorted {
		count[reg.serviceName]++
		created[reg.serviceName] = reg.created
	}
	current := make(map[string]*serviceUnit)
	rejected := make(map[string]string)
	resolved := make(map[string]serviceBinding)
	for _, reg := range sorted {
		name := reg.serviceName
		switch {
		case count[name] > 1:
			rejected[name] = fmt.Sprintf("service %s: duplicate contract registrations", name)
		case reg.invalid != nil:
			rejected[name] = fmt.Sprintf("service %s: %v", name, reg.invalid)
		default:
			binding, note, err := resolveBinding(reg, bindings)
			if err != nil {
				rejected[name] = fmt.Sprintf("service %s: %v", name, err)
				continue
			}
			resolved[name] = binding
			if note != "" {
				report.overrides[name] = note
			}
		}
	}
	// Rewrites may target any service with a contract, so validate them against
	// the effective bindings.
	effective := maps.Clone(bindings.Services)
	if effective == nil {
		effective = make(map[string]serviceBinding)
	}
	for name := range count {
		if unit := lastGood[name]; unit != nil {
			effective[name] = unit.binding
		}
	}
	maps.Copy(effective, resolved)
	// Every registered service is known, whichever way it fails. Rewrites
	// into a target that is not served are denied in assemble.
	for name := range count {
		if _, known := effective[name]; !known {
			effective[name] = serviceBinding{}
		}
	}
	effectiveBindings := bindings
	effectiveBindings.Services = effective
	lastGood, report.dropped, report.rootCollisions = refreshUnits(lastGood, bindings, effectiveBindings, defaultVisibility)
	for _, reg := range sorted {
		name := reg.serviceName
		binding, ok := resolved[name]
		if !ok {
			continue
		}
		if prev := lastGood[name]; prev != nil && prev.digest == registrationDigest(reg, binding, effectiveBindings) {
			current[name] = prev
			continue
		}
		unit, err := compileService(reg, binding, effectiveBindings, defaultVisibility)
		if err != nil {
			rejected[name] = fmt.Sprintf("service %s: %v", name, err)
			if collision := (*rootCollisionError)(nil); errors.As(err, &collision) {
				if report.rootCollisions == nil {
					report.rootCollisions = make(map[string]string)
				}
				report.rootCollisions[name] = rejected[name]
			}
			continue
		}
		current[name] = unit
	}
	preferred := maps.Clone(current)
	for name := range rejected {
		if prev := lastGood[name]; prev != nil {
			preferred[name] = prev
		}
	}

	out, accepted, conflicts := selectUnits(preferred, lastGood, created, effectiveBindings)
	report.accepted = accepted
	for name := range count {
		binding, ok := resolved[name]
		if !ok {
			binding = bindings.Services[name]
		}
		outcome := serviceOutcome{serving: servingNone, rejection: rejected[name]}
		if message, failed := conflicts[name]; failed {
			outcome.rejection = message
		}
		if unit := accepted[name]; unit != nil {
			outcome.serving = servingLastGood
			if unit == current[name] {
				outcome.serving = servingCurrent
			}
			binding = unit.binding
			outcome.counts = out.counts[name]
			outcome.warnings = slices.Sorted(slices.Values(out.aliasWarnings[name]))
		}
		outcome.publish, outcome.enabled = binding.published(), binding.enabled()
		if unit := accepted[name]; unit != nil {
			outcome.segments = unit.segments
			outcome.extras = unit.extras
		}
		report.services[name] = outcome
	}
	// A disabled service's prefix, and so its alternate hosts, return 503.
	// A root service's segments do the same.
	for _, name := range slices.Sorted(maps.Keys(accepted)) {
		if binding := accepted[name].binding; !binding.enabled() {
			if binding.root() {
				out.unserved = append(out.unserved, accepted[name].segments...)
			} else {
				out.unserved = append(out.unserved, binding.Prefix)
			}
		}
	}
	// Only bindings entries declare that a service must have a contract, so
	// only they are reported missing, and their prefixes fail closed (503)
	// while no contract is accepted.
	for _, name := range slices.Sorted(maps.Keys(bindings.Services)) {
		binding := bindings.Services[name]
		if count[name] == 0 {
			report.services[name] = serviceOutcome{serving: servingNone, missing: true, publish: binding.published(), enabled: binding.enabled()}
		}
		if accepted[name] == nil {
			// A root service without a contract has no segments to close.
			prefix := binding.Prefix
			if prefix == "" {
				prefix = "/" + name
			}
			if prefix != rootPrefix {
				out.unserved = append(out.unserved, prefix)
			}
		}
	}
	return out, report
}

// refreshUnits compiles each last-good unit again from its contract when the
// bindings it depends on changed, so that a service kept on its last good
// contract follows new bindings too. A unit that no longer compiles is
// dropped, as if it had never been accepted, and described in dropped.
//
// collisions holds, of those, the root services a bindings entry took a
// segment from.
func refreshUnits(units map[string]*serviceUnit, bindings, effective upstreamBindings, defaultVisibility operationVisibility) (out map[string]*serviceUnit, dropped, collisions map[string]string) {
	for _, name := range slices.Sorted(maps.Keys(units)) {
		unit := units[name]
		binding, _, err := resolveBinding(unit.reg, bindings)
		if err == nil && unit.digest == registrationDigest(unit.reg, binding, effective) {
			continue
		}
		if out == nil {
			out = maps.Clone(units)
		}
		delete(out, name)
		var fresh *serviceUnit
		if err == nil {
			fresh, err = compileService(unit.reg, binding, effective, defaultVisibility)
		}
		if err != nil {
			if dropped == nil {
				dropped = make(map[string]string)
			}
			dropped[name] = fmt.Sprintf("service %s: last good contract no longer compiles with the bindings: %v", name, err)
			if collision := (*rootCollisionError)(nil); errors.As(err, &collision) {
				if collisions == nil {
					collisions = make(map[string]string)
				}
				collisions[name] = dropped[name]
			}
			continue
		}
		out[name] = fresh
	}
	if out == nil {
		return units, nil, nil
	}
	return out, dropped, collisions
}

// compileStrict treats any rejected contract, and any rewrite into a service
// without a contract, as an error. It is for one-shot use such as
// -print-spec. A bound service without a contract is not an error: it fails
// closed, and the document leaves it out.
func compileStrict(regs []registration, bindings upstreamBindings) (candidate, error) {
	out, report := compile(regs, bindings, nil)
	for _, name := range slices.Sorted(maps.Keys(report.services)) {
		if outcome := report.services[name]; outcome.rejection != "" {
			return out, errors.New(outcome.rejection)
		}
	}
	if problems := rewritesWithoutContract(report); len(problems) > 0 {
		return out, errors.New(problems[0])
	}
	return out, nil
}

// rewritesWithoutContract describes each served rewrite whose target service
// has no accepted contract, which one-shot checks treat as errors.
func rewritesWithoutContract(report compileReport) []string {
	var problems []string
	for _, name := range slices.Sorted(maps.Keys(report.accepted)) {
		unit := report.accepted[name]
		for _, from := range slices.SortedFunc(maps.Keys(unit.aliases), compareOperationKeys) {
			if target := unit.aliases[from].service; report.accepted[target] == nil {
				problems = append(problems, fmt.Sprintf("service %s: rewrite %s %s targets service %q without a contract", name, from.method, from.path, target))
			}
		}
	}
	return problems
}

// selectUnits assembles every preferred unit together. When that fails it
// starts from every service's last-good unit, which is valid because a subset
// of a previously valid set is valid. It then tries to upgrade each changed
// established service, then admits services that have no last-good unit, each
// group ordered by contract creation time (older first) and then service name.
// When admitting a unit fails, one unit is rejected and admission restarts
// from the seed without it, so every undo is re-validated. The rejected unit
// is the one being admitted, unless the failure lies in another unit that was
// itself admitted in this pass (for example a rewrite owner), which is
// rejected instead. A service with a last-good unit therefore ends up current
// or last-good, never omitted. Among new contracts the older one wins. A pod
// that already serves last-good units may differ from a fresh pod when an old
// and a changed contract conflict.
func selectUnits(preferred, lastGood map[string]*serviceUnit, created map[string]time.Time, bindings upstreamBindings) (candidate, map[string]*serviceUnit, map[string]string) {
	if out, err := assemble(preferred, bindings, ""); err == nil {
		return out, preferred, nil
	}
	order := slices.SortedFunc(maps.Keys(preferred), func(a, b string) int {
		if c := created[a].Compare(created[b]); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	})
	conflicts := make(map[string]string)
	rejected := make(map[string]bool)
	// Trials check without rendering. Rendering accepts whatever passes the
	// checks, but if it ever fails, the admission runs again with rendering
	// trials, so the unit that makes it fail is the one rejected.
	check := validateAssembly
	rendering := false
	seed := make(map[string]*serviceUnit)
	for _, name := range order {
		if unit := lastGood[name]; unit != nil {
			seed[name] = unit
		}
	}
	for {
		err := validateAssembly(seed, bindings, "")
		if err == nil {
			break
		}
		// Cannot happen while bindings are fixed. Drop only the service at fault.
		bad := faultService(err)
		if _, present := seed[bad]; !present {
			clear(seed)
			break
		}
		conflicts[bad] = fmt.Sprintf("service %s: %v", bad, err)
		delete(seed, bad)
	}
restart:
	for {
		accepted := maps.Clone(seed)
		for _, established := range []bool{true, false} {
			for _, name := range order {
				unit := preferred[name]
				if (lastGood[name] != nil) != established || accepted[name] == unit || rejected[name] {
					continue
				}
				previous, had := accepted[name]
				accepted[name] = unit
				err := check(accepted, bindings, name)
				if err == nil {
					continue
				}
				if had {
					accepted[name] = previous
				} else {
					delete(accepted, name)
				}
				culprit := faultService(err)
				other, present := accepted[culprit]
				blameCulprit := culprit != "" && culprit != name && present
				switch {
				case blameCulprit && other != lastGood[culprit]:
					conflicts[culprit] = fmt.Sprintf("service %s: %v", culprit, err)
					rejected[culprit] = true
				case culprit != "" && culprit != name:
					conflicts[name] = fmt.Sprintf("service %s: conflicts with service %s: %v", name, culprit, err)
					rejected[name] = true
				default:
					conflicts[name] = fmt.Sprintf("service %s: %v", name, err)
					rejected[name] = true
				}
				continue restart
			}
		}
		out, err := assemble(accepted, bindings, "")
		if err != nil && !rendering {
			check, rendering = func(units map[string]*serviceUnit, bindings upstreamBindings, prefer string) error {
				_, err := assemble(units, bindings, prefer)
				return err
			}, true
			continue restart
		}
		if err != nil {
			// Unreachable: every admitted step rendered. Fall back to the seed.
			out, _ = assemble(seed, bindings, "")
			return out, seed, conflicts
		}
		return out, accepted, conflicts
	}
}

// assemblyError names the service whose contract caused a cross-service
// failure, so the compiler can reject that service.
type assemblyError struct {
	service string
	err     error
}

func (e *assemblyError) Error() string { return e.err.Error() }
func (e *assemblyError) Unwrap() error { return e.err }

func faultService(err error) string {
	var fault *assemblyError
	if errors.As(err, &fault) {
		return fault.service
	}
	return ""
}

// assemble merges validated units into one candidate and runs the checks that
// span services: rewrites, route and OpenAPI endpoint conflicts, duplicate
// operationIds and component imports.
// renderYAML writes the composed document as YAML. Tests replace it to make
// rendering fail.
var renderYAML = jsonToYAML

func assemble(units map[string]*serviceUnit, bindings upstreamBindings, prefer string) (candidate, error) {
	return assembleUnits(units, bindings, prefer, true)
}

// validateAssembly runs every check of assemble without rendering the
// document, for the trial assemblies that only need to know whether a set of
// units fits together.
func validateAssembly(units map[string]*serviceUnit, bindings upstreamBindings, prefer string) error {
	_, err := assembleUnits(units, bindings, prefer, false)
	return err
}

func assembleUnits(units map[string]*serviceUnit, bindings upstreamBindings, prefer string, render bool) (candidate, error) {
	var out candidate
	native := make(map[operationKey]sourceOperation)
	aliases := make(map[operationKey]aliasTarget)
	// owners maps each rewrite to the service that defines it, and keyOwners
	// each public key to the service whose prefix it is under.
	owners := make(map[operationKey]string)
	keyOwners := make(map[operationKey]string)
	deniedBy := make(map[operationKey]string)
	deny := func(key operationKey, owner string) {
		out.denied = append(out.denied, key)
		deniedBy[key] = owner
	}
	components := make(map[string]map[string]any)
	out.contractServices = slices.Sorted(maps.Keys(units))
	out.services = make(map[string]serviceBinding, len(units))
	prefixOwners := make(map[string]string)
	out.owners = prefixOwners
	for _, name := range out.contractServices {
		unit := units[name]
		out.services[name] = unit.binding
		// A root service owns the first segments of its routes, as a prefix.
		claimed := []string{unit.binding.Prefix}
		if unit.binding.root() {
			claimed = unit.segments
			out.root = name
		}
		for _, prefix := range claimed {
			if prefix == "" {
				continue
			}
			if other, taken := prefixOwners[prefix]; taken {
				// Blame the service being admitted, else the later one.
				blamed, holder := name, other
				if prefer == other {
					blamed, holder = other, name
				}
				return out, &assemblyError{blamed, fmt.Errorf("prefix %s is already used by service %s", prefix, holder)}
			}
			prefixOwners[prefix] = name
		}
		// A disabled service keeps its prefix, and contributes nothing else.
		if !unit.binding.enabled() {
			continue
		}
		maps.Copy(native, unit.native)
		for key := range unit.native {
			keyOwners[key] = name
		}
		maps.Copy(aliases, unit.aliases)
		for from := range unit.aliases {
			owners[from] = name
			keyOwners[from] = name
		}
		for _, key := range unit.denied {
			deny(key, name)
		}
		out.passthrough = append(out.passthrough, unit.passthrough...)
		out.extras = append(out.extras, unit.extras...)
	}

	published := make(map[operationKey]sourceOperation, len(native)+len(aliases))
	for key, op := range native {
		if op.visibility == visibilityInternal {
			deny(key, keyOwners[key])
		} else {
			published[key] = op
		}
	}
	// Check rewrites in a stable order, those owned by the service being
	// admitted first, so the reported fault does not depend on map order.
	aliasKeys := slices.SortedFunc(maps.Keys(aliases), compareOperationKeys)
	slices.SortStableFunc(aliasKeys, func(a, b operationKey) int {
		return cmpBool(owners[b] == prefer, owners[a] == prefer)
	})
	for _, from := range aliasKeys {
		alias := aliases[from]
		owner := owners[from]
		targetUnit, serving := units[alias.service]
		// A rewrite that cannot reach its served target is denied and reported
		// on its owner. It never faults a service, so the outcome does not
		// depend on arrival order or on what was served before.
		warn := func(format string, args ...any) {
			delete(published, from)
			deny(from, owner)
			if out.aliasWarnings == nil {
				out.aliasWarnings = make(map[string][]string)
			}
			out.aliasWarnings[owner] = append(out.aliasWarnings[owner], fmt.Sprintf(format, args...))
		}
		if !serving {
			warn("rewrite %s %s targets service %s, which has no serving contract", from.method, from.path, alias.service)
			continue
		}
		if !targetUnit.binding.enabled() {
			warn("rewrite %s %s targets service %s, which is disabled", from.method, from.path, alias.service)
			continue
		}
		destination, mapped := targetUnit.binding.publicPath(alias.key.path)
		if !mapped {
			warn("rewrite %s %s targets %s outside service %s", from.method, from.path, alias.key.path, alias.service)
			continue
		}
		to := operationKey{alias.key.method, destination}
		original := native[from]
		target, exists := native[to]
		if original.visibility == visibilityInternal || target.visibility == visibilityInternal {
			delete(published, from)
			deny(from, owner)
			continue
		}
		_, targetRewritten := aliases[to]
		if !exists || targetRewritten {
			warn("rewrite %s %s has missing or rewritten target %s", from.method, from.path, to.path)
			continue
		}
		// An unlisted alias or source, or an owner that does not publish, keeps
		// the alias out of the document. An unlisted target already does.
		if alias.visibility != visibilityPublic || original.visibility == visibilityUnlisted || !units[owner].binding.published() {
			target.visibility = visibilityUnlisted
		}
		// A rewrite keeps the SDK identity of the original public route.
		target.operationID = original.operationID
		target.alias = &routeAlias{owner: owner, key: from, successor: to.path, aliasOptions: alias.aliasOptions, rewrite: alias.rewrite}
		published[from] = target
	}
	// An alias preflights like its target: where the target has an OPTIONS
	// operation, the alias gets one too, unless any OPTIONS route, denial or
	// unselected operation could match a path of the alias, so the derived
	// one never stands in for another.
	var optionPaths []string
	for _, keys := range [][]operationKey{slices.Collect(maps.Keys(native)), slices.Collect(maps.Keys(aliases)), out.denied, out.passthrough} {
		for _, key := range keys {
			if key.method == http.MethodOptions {
				optionPaths = append(optionPaths, key.path)
			}
		}
	}
	for _, extra := range out.extras {
		if extra.key.method == http.MethodOptions {
			optionPaths = append(optionPaths, extra.key.path)
		}
	}
	for _, from := range slices.SortedFunc(maps.Keys(aliases), compareOperationKeys) {
		routed, ok := published[from]
		if !ok || routed.alias == nil || from.method == http.MethodOptions ||
			slices.ContainsFunc(optionPaths, func(path string) bool { return templatesOverlap(path, from.path) }) {
			continue
		}
		successor := operationKey{http.MethodOptions, routed.alias.successor}
		target, exists := native[successor]
		if _, rewritten := aliases[successor]; !exists || rewritten || target.visibility == visibilityInternal {
			continue
		}
		if routed.visibility == visibilityUnlisted {
			target.visibility = visibilityUnlisted
		}
		key := operationKey{http.MethodOptions, from.path}
		target.operationID = ""
		target.alias = &routeAlias{owner: routed.alias.owner, key: key, successor: successor.path, aliasOptions: routed.alias.aliasOptions,
			rewrite: routed.alias.rewrite, derived: true}
		published[key] = target
		keyOwners[key] = routed.alias.owner
		optionPaths = append(optionPaths, from.path)
	}
	paths := make(map[string]map[string]any)
	tags := make(documentTags)
	operationIDs := make(map[string]operationKey)
	unlistedComponents := map[string]map[string]any{unlistedOutput: nil}
	documentedSources := make(map[string]*sourceDoc)
	checkedTags := make(map[string]bool)
	out.counts = make(map[string]serviceCounts, len(units))
	count := func(owner string, update func(*serviceCounts)) {
		counts := out.counts[owner]
		update(&counts)
		out.counts[owner] = counts
	}
	for _, extra := range out.extras {
		count(extra.service, func(c *serviceCounts) { c.routes++ })
	}
	for _, key := range slices.SortedFunc(maps.Keys(published), compareOperationKeys) {
		source := published[key]
		if key.path == bindings.OpenAPI.YAMLPath || key.path == bindings.OpenAPI.JSONPath {
			return out, &assemblyError{source.service, fmt.Errorf("OpenAPI endpoint conflicts with route %s %s", key.method, key.path)}
		}
		var encodedSlash []string
		if source.alias == nil {
			encodedSlash = source.encodedSlash
		}
		out.routes = append(out.routes, compiledOperation{key, source.service, source.path, source.protected, source.alias, encodedSlash})
		count(keyOwners[key], func(c *serviceCounts) { c.routes++ })
		operationComponents := components
		if source.visibility == visibilityUnlisted {
			operationComponents = unlistedComponents
		}
		normalized, err := importReferences(source.doc, source.service, *source.source, operationComponents)
		if err != nil {
			return out, &assemblyError{source.service, fmt.Errorf("%s %s: %w", key.method, key.path, err)}
		}
		if source.visibility == visibilityUnlisted {
			continue
		}
		documentedSources[source.service] = source.source
		if paths[key.path] == nil {
			paths[key.path] = make(map[string]any)
		}
		operation := normalized.(map[string]any)
		operationTags, err := applyTagOptions(operation, source.service, bindings.OpenAPI)
		if err != nil {
			return out, &assemblyError{source.service, fmt.Errorf("%s %s: %w", key.method, key.path, err)}
		}
		for _, tag := range operationTags {
			overrides, warnings := source.source.tagOverrides(tag.original)
			if id := source.service + "\x00" + tag.original; !checkedTags[id] {
				checkedTags[id] = true
				if out.aliasWarnings == nil {
					out.aliasWarnings = make(map[string][]string)
				}
				out.aliasWarnings[source.service] = append(out.aliasWarnings[source.service], warnings...)
			}
			tags.add(source.service, tag, source.source.tagDescription(tag.original), overrides)
		}
		security := make(securityRequirements, 0, len(source.requirements))
		// Each requirement keeps all its schemes, which must all be met, in a
		// stable order.
		for _, alternative := range source.requirements {
			requirement := make(map[string][]string, len(alternative))
			for _, profile := range slices.Sorted(maps.Keys(alternative)) {
				name, err := importComponent(source.service, "securitySchemes", profile, *source.source, components)
				if err != nil {
					return out, &assemblyError{source.service, err}
				}
				requirement[name] = alternative[profile]
			}
			security = append(security, requirement)
		}
		operation["security"] = security
		if id := source.operationID; id != "" {
			if other, exists := operationIDs[id]; exists {
				// Both services are at fault, so name neither.
				return out, &assemblyError{"", fmt.Errorf("duplicate operationId %q on %s %s and %s %s", id, other.method, other.path, key.method, key.path)}
			}
			operationIDs[id] = key
			operation["operationId"] = id
		}
		if render {
			paths[key.path][strings.ToLower(key.method)] = operation
		}
		count(keyOwners[key], func(c *serviceCounts) { c.documented++ })
	}
	for _, service := range slices.Sorted(maps.Keys(documentedSources)) {
		if err := mapImportedExtenders(service, *documentedSources[service], components); err != nil {
			return out, &assemblyError{service, err}
		}
	}

	if !render {
		return out, nil
	}
	mergeSecuritySchemes(components, paths)
	document := map[string]any{
		"openapi":    "3.1.0",
		"info":       bindings.OpenAPI.info(),
		"servers":    []map[string]string{{"url": "https://" + bindings.Hostname}},
		"paths":      paths,
		"components": components,
	}
	if len(tags) > 0 {
		document["tags"], document["x-tagGroups"] = tags.render(func(service string) string { return units[service].binding.Title })
	}
	rawJSON, err := json.Marshal(document)
	if err != nil {
		return out, err
	}
	// Write the YAML from the JSON without parsing it back into a tree. It
	// accepts any JSON document, so rendering cannot reject what passed the
	// checks above.
	out.specYAML, err = renderYAML(rawJSON)
	if err != nil {
		return out, err
	}
	if bindings.OpenAPI.JSONPath != "" {
		out.specJSON = rawJSON
	}
	slices.SortFunc(out.routes, func(a, b compiledOperation) int {
		return strings.Compare(a.key.method+" "+a.key.path, b.key.method+" "+b.key.path)
	})
	hash := sha256.New()
	hash.Write(rawJSON)
	fmt.Fprintf(hash, "services %v\n", out.contractServices)
	for _, name := range out.contractServices {
		binding := units[name].binding
		fmt.Fprintf(hash, "upstream %s %s %s %s %s enabled=%v\n", name, binding.Origin, binding.Prefix, binding.Mount, binding.DebugOrigin, binding.enabled())
		// A disabled root service closes its segments without routing them.
		if binding.root() {
			fmt.Fprintf(hash, "segments %s %v\n", name, units[name].segments)
		}
	}
	for _, route := range out.routes {
		fmt.Fprintf(hash, "%s %s => %s %s %v\n", route.key.method, route.key.path, route.service, route.path, route.protected)
		// What an alias's responses announce is not in the document when it is
		// unlisted, so it is part of the revision here.
		if len(route.encodedSlash) > 0 && route.alias == nil {
			fmt.Fprintf(hash, "encoded-slash %s %s %v\n", route.key.method, route.key.path, route.encodedSlash)
		}
		if alias := route.alias; alias != nil {
			fmt.Fprintf(hash, "alias %s %s => %s deprecated=%v sunset=%s\n", alias.key.method, alias.key.path, alias.successor, alias.deprecated, alias.sunset.Format(time.RFC3339))
		}
	}
	slices.SortFunc(out.extras, func(a, b compiledOperation) int { return compareOperationKeys(a.key, b.key) })
	for _, extra := range out.extras {
		fmt.Fprintf(hash, "extra %s %s => %s %s %v\n", extra.key.method, extra.key.path, extra.service, extra.path, extra.protected)
	}
	slices.SortFunc(out.denied, compareOperationKeys)
	out.denied = slices.Compact(out.denied)
	for _, key := range out.denied {
		fmt.Fprintf(hash, "internal %s %s\n", key.method, key.path)
		count(deniedBy[key], func(c *serviceCounts) { c.denied++ })
	}
	slices.SortFunc(out.passthrough, compareOperationKeys)
	for _, key := range out.passthrough {
		fmt.Fprintf(hash, "unselected %s %s\n", key.method, key.path)
	}
	out.revision = hex.EncodeToString(hash.Sum(nil))
	return out, nil
}

// templatesOverlap reports whether some path could match both templates. A
// parameter or a template inside a segment may match any segment, and an
// extra route's trailing /* any rest of the path, so it errs towards true.
func templatesOverlap(a, b string) bool {
	as, bs := strings.Split(a, "/"), strings.Split(b, "/")
	if as[len(as)-1] == "*" || bs[len(bs)-1] == "*" {
		if bs[len(bs)-1] == "*" {
			as, bs = bs, as
		}
		as = as[:len(as)-1]
		if len(bs) < len(as) {
			return false
		}
		bs = bs[:len(as)]
	}
	if len(as) != len(bs) {
		return false
	}
	for i := range as {
		if as[i] != bs[i] && !strings.Contains(as[i], "{") && !strings.Contains(bs[i], "{") {
			return false
		}
	}
	return true
}

func cmpBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	default:
		return -1
	}
}

func compareOperationKeys(a, b operationKey) int {
	if cmp := strings.Compare(a.method, b.method); cmp != 0 {
		return cmp
	}
	return strings.Compare(a.path, b.path)
}
