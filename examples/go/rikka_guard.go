// Package rikkaguard implements the reference Deterministic Host Guard, 6-Layer Brain Loader,
// Evidence-Based Posture Engine, Scope Gate, Dual-Canary Anti-Soft-200 Filter, OASIS SARIF v2.1.0
// Exporter, 4D Maturity Evaluator (RIKKA-ARCH-01), and Atomic Secure HTTP Transport Adapter (RK-N01) for Rikka (v1.5.1).
//
// Zero external dependencies — Go standard library only.
package rikkaguard

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// PolicyVersion identifies the Rikka guard contract version implemented by this package.
const PolicyVersion = "1.5.1"

var (
	allowedAgents  = map[string]bool{"stress": true, "va": true, "pentest": true, "analyst": true}
	allowedMethods = map[string]bool{"GET": true, "HEAD": true, "OPTIONS": true}

	domainWeights = []struct {
		ID        string
		MaxPoints int
	}{
		{"transport_crypto", 20},
		{"http_headers_cookies", 15},
		{"authentication_access", 20},
		{"exposure_supply_chain", 20},
		{"perimeter_waf_input", 15},
		{"capacity_resilience", 10},
	}

	cognitiveLayers = []struct {
		Folder   string
		Filename string
	}{
		{"souls", "SOUL.md"},
		{"rules", "RULES.md"},
		{"skills", "SKILL.md"},
		{"styles", "STYLE.md"},
		{"workflows", "WORKFLOW.md"},
		{"memorys", "MEMORY.md"},
	}

	defaultMutatingTokens = []string{
		"artisan", "cancel", "clear", "cmd", "deactivate", "delete", "destroy",
		"disable", "drop", "eval", "exec", "execute", "flush", "format",
		"install", "kill", "logoff", "logout", "migrate", "purge", "reboot",
		"remove", "reset", "restart", "revoke", "seed", "shell", "shutdown",
		"signoff", "signout", "stop", "truncate", "uninstall", "unsubscribe", "wipe",
	}

	defaultConcatenatedSubstrings = []string{
		"deactivate", "delete", "destroy", "logoff", "logout", "purge", "reboot",
		"revoke", "shutdown", "signoff", "signout", "truncate", "uninstall", "unsubscribe",
	}

	frontmatterRe   = regexp.MustCompile(`(?s)\A---\r?\n.*?\r?\n---\r?\n*`)
	namespaceRe     = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
	sessionNonceRe  = regexp.MustCompile(`^[a-zA-Z0-9_-]{4,64}$`)
	controlRe       = regexp.MustCompile(`[\x00-\x1f\x7f]`)
	smugglingRe     = regexp.MustCompile(`[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\x{200b}-\x{200f}\x{202a}-\x{202e}\x{2066}-\x{2069}\x{feff}\x{e0000}-\x{e007f}]`)
	cleanPathRe     = regexp.MustCompile(`^/[a-zA-Z0-9._\-~/]+$`)
	canonicalIPv4Re = regexp.MustCompile(`^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$`)
	singleNumericRe = regexp.MustCompile(`(?i)^(?:0x[0-9a-f]+|[0-9]+)$`)
	numericHostRe   = regexp.MustCompile(`^[0-9.xXa-fA-F]+$`)
	camelSplit1Re   = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	camelSplit2Re   = regexp.MustCompile(`([A-Z]+)([A-Z][a-z])`)
	tokenSplitRe    = regexp.MustCompile(`[._\-\s]+`)
	nonAlnumRe      = regexp.MustCompile(`[^a-zA-Z0-9]`)
	rfc3339Re       = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$`)
	headerNameRe    = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+\-.^_` + "`" + `|~]+$`)
	headerBadValRe  = regexp.MustCompile("[\r\n\x00]")
	keySepRe        = regexp.MustCompile(`[^a-zA-Z0-9]+`)

	safeAuditMetaKeys = map[string]bool{
		"cookie_flags": true, "cookies_flags": true, "session_id_rotated": true, "session_rotated": true,
		"csrf_token_present": true, "xsrf_token_present": true, "token_count": true, "max_tokens": true,
		"prompt_tokens": true, "completion_tokens": true, "total_tokens": true, "input_tokens": true,
		"output_tokens": true, "session_timeout": true, "session_ttl": true, "session_lifetime": true,
		"password_policy": true, "password_min_length": true, "key_size": true, "key_bits": true,
		"public_key": true, "public_key_alg": true, "api_key_required": true, "token_type": true,
		"auth_type": true, "cookie_count": true,
	}
	safeMetaSuffixes = []string{
		"_present", "_rotated", "_enabled", "_required", "_valid", "_verified",
		"_configured", "_enforced", "_count", "_length", "_policy", "_flags",
		"_ttl", "_timeout", "_lifetime", "_alg", "_algorithm", "_type",
		"_size", "_bits", "_header_name",
	}
	safeBoolPrefixes = []string{
		"has_", "is_", "require_", "requires_", "use_", "uses_", "allow_", "supports_",
	}
	sensitiveExactKeys = map[string]bool{
		"token": true, "tokens": true, "cookie": true, "cookies": true, "session": true, "sessions": true,
		"authorization": true, "proxy_authorization": true, "set_cookie": true, "dsn": true,
		"connection_string": true, "credential": true, "credentials": true, "secret": true, "secrets": true,
		"password": true, "passwd": true, "passphrase": true, "pwd": true, "apikey": true, "api_key": true,
		"access_key": true, "private_key": true, "client_secret": true, "app_key": true, "session_id": true,
		"auth_header": true, "bearer": true,
	}
	sensitiveLastTokens = map[string]bool{
		"password": true, "passwd": true, "passphrase": true, "pwd": true, "secret": true, "secrets": true,
		"token": true, "tokens": true, "credential": true, "credentials": true, "cookie": true, "cookies": true,
		"dsn": true, "authorization": true, "apikey": true, "passcode": true, "pin": true,
	}
	sensitiveLastPairs = map[string]bool{
		"api_key": true, "access_key": true, "private_key": true, "app_key": true, "signing_key": true,
		"encryption_key": true, "master_key": true, "secret_key": true, "auth_key": true, "session_id": true,
		"connection_string": true, "set_cookie": true, "proxy_authorization": true,
	}

	telemetryTagRe = regexp.MustCompile(`(?i)<\s*/?\s*untrusted_target_telemetry\b[^>]*>`)
	extImgRe       = regexp.MustCompile(`(?i)!\[[^\]]*\]\(\s*<?https?://[^)\s>]+>?\s*\)`)
	refImgRe       = regexp.MustCompile(`!\[[^\]]*\]\[[^\]]*\]`)
	refLinkRe      = regexp.MustCompile(`(?im)^\s*\[[^\]]+\]:\s*https?://\S+`)
	htmlImgRe      = regexp.MustCompile(`(?i)<img\b[^>]*>`)

	canaryHexRe   = regexp.MustCompile(`(?i)\b[0-9a-f]{24,64}\b`)
	canaryUUIDRe  = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	canaryTSRe    = regexp.MustCompile(`\b\d{10,13}\b`)
	wsCollapseRe  = regexp.MustCompile(`\s+`)
	htmlShellRe   = regexp.MustCompile(`(?i)^\s*(?:<!DOCTYPE\s+html|<html[\s>])`)
	htmlTitleRe   = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	sarifRuleName = regexp.MustCompile(`[^A-Za-z0-9_]`)

	secretPatterns = []struct {
		Re   *regexp.Regexp
		Repl string
	}{
		{regexp.MustCompile(`(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`), "[REDACTED_PRIVATE_KEY]"},
		{regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9+/_=.\-]{12,}`), "$1 [REDACTED]"},
		{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`), "[REDACTED_JWT]"},
		{regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), "[REDACTED_AWS_KEY]"},
		{regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`), "[REDACTED_GITHUB_TOKEN]"},
		{regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`), "[REDACTED_GITHUB_TOKEN]"},
		{regexp.MustCompile(`\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,}\b`), "[REDACTED_API_KEY]"},
		{regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b`), "[REDACTED_STRIPE_KEY]"},
		{regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`), "[REDACTED_GOOGLE_KEY]"},
		{regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9\-]{12,}\b`), "[REDACTED_SLACK_TOKEN]"},
		{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@]+:)([^/\s@]+)(@)`), "$1[REDACTED]$3"},
		{regexp.MustCompile(`(?i)((?:["']?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|app[_-]?key|db[_-]?password|cookie|set-cookie)["']?)\s*[:=]\s*["']?)([^\s"',;}{)\]]{3,})(["']?)`), "$1[REDACTED]$3"},
	}

	nonGlobalPrefixes = mustParsePrefixes([]string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
		"::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32",
		"2002::/16", "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	})

	mutatingOnce   sync.Once
	mutatingSet    map[string]bool
	concatSubsList []string
)

func mustParsePrefixes(cidrs []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

func loadMutatingRules() (map[string]bool, []string) {
	mutatingOnce.Do(func() {
		mutatingSet = make(map[string]bool, len(defaultMutatingTokens))
		for _, tok := range defaultMutatingTokens {
			mutatingSet[tok] = true
		}
		concatSubsList = append([]string(nil), defaultConcatenatedSubstrings...)

		_, file, _, ok := runtime.Caller(0)
		if !ok {
			return
		}
		jsonPath := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "standards", "mutating-tokens.json"))
		info, err := os.Lstat(jsonPath)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return
		}
		raw, err := os.ReadFile(jsonPath)
		if err != nil {
			return
		}
		var doc struct {
			Tokens                 []string `json:"tokens"`
			ConcatenatedSubstrings []string `json:"concatenated_substrings"`
		}
		if json.Unmarshal(raw, &doc) == nil && len(doc.Tokens) > 0 {
			m := make(map[string]bool, len(doc.Tokens))
			for _, t := range doc.Tokens {
				m[t] = true
			}
			mutatingSet = m
			concatSubsList = doc.ConcatenatedSubstrings
		}
	})
	return mutatingSet, concatSubsList
}

// StripFrontmatter removes a leading YAML frontmatter block from Markdown content.
func StripFrontmatter(markdown string) string {
	return strings.TrimSpace(frontmatterRe.ReplaceAllString(markdown, ""))
}

func hasSymlinkSegment(realRoot, candidate string) bool {
	rel, err := filepath.Rel(realRoot, candidate)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return true
	}
	cursor := realRoot
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cursor = filepath.Join(cursor, part)
		fi, err := os.Lstat(cursor)
		if err != nil {
			return true
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return true
		}
	}
	return false
}

func resolveContainedFile(realRoot string, candidates []string) (string, error) {
	for _, candidate := range candidates {
		fi, err := os.Lstat(candidate)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return "", err
		}
		if fi.Mode()&os.ModeSymlink != 0 || hasSymlinkSegment(realRoot, candidate) {
			return "", fmt.Errorf("symlinked cognitive layer is forbidden: %s", candidate)
		}
		resolved, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			return "", err
		}
		resolvedAbs, err := filepath.Abs(resolved)
		if err != nil {
			return "", err
		}
		rel, err := filepath.Rel(realRoot, resolvedAbs)
		if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			return "", fmt.Errorf("cognitive layer escapes project_root containment: %s", candidate)
		}
		rInfo, err := os.Stat(resolvedAbs)
		if err != nil || !rInfo.Mode().IsRegular() {
			return "", fmt.Errorf("cognitive layer is not a regular file: %s", candidate)
		}
		return resolvedAbs, nil
	}
	return "", nil
}

// AssembleSystemPrompt loads Rikka's 6 cognitive layers + shared attack-taxonomy memory fail-closed.
func AssembleSystemPrompt(projectRoot, agent, namespace string) (string, error) {
	if !allowedAgents[agent] {
		return "", fmt.Errorf("unsupported Rikka agent key: %s", agent)
	}
	if namespace == "" {
		namespace = "rikka"
	}
	if !namespaceRe.MatchString(namespace) {
		return "", fmt.Errorf("invalid Rikka namespace: %s", namespace)
	}

	rootInfo, err := os.Lstat(projectRoot)
	if err != nil {
		return "", fmt.Errorf("project root directory does not exist: %s", projectRoot)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("refusing symlinked project_root: %s", projectRoot)
	}
	if !rootInfo.IsDir() {
		return "", fmt.Errorf("project root is not a directory: %s", projectRoot)
	}
	realRoot, err := filepath.EvalSymlinks(projectRoot)
	if err != nil {
		return "", err
	}
	realRoot, err = filepath.Abs(realRoot)
	if err != nil {
		return "", err
	}

	sections := make([]string, 0, len(cognitiveLayers)+1)
	for _, layer := range cognitiveLayers {
		resolved, err := resolveContainedFile(realRoot, []string{
			filepath.Join(realRoot, ".agents", layer.Folder, namespace, agent, layer.Filename),
			filepath.Join(realRoot, layer.Folder, agent, layer.Filename),
		})
		if err != nil {
			return "", err
		}
		if resolved == "" {
			return "", fmt.Errorf("missing required Rikka cognitive layer [%s/%s/%s]", layer.Folder, agent, layer.Filename)
		}
		raw, err := os.ReadFile(resolved)
		if err != nil {
			return "", err
		}
		body := StripFrontmatter(string(raw))
		if body == "" {
			return "", fmt.Errorf("empty Rikka cognitive layer [%s]", resolved)
		}
		sections = append(sections, body)
	}

	taxPath, err := resolveContainedFile(realRoot, []string{
		filepath.Join(realRoot, ".agents", "memorys", namespace, "attack-taxonomy", "MEMORY.md"),
		filepath.Join(realRoot, "memorys", "attack-taxonomy", "MEMORY.md"),
	})
	if err != nil {
		return "", err
	}
	if taxPath == "" {
		return "", errors.New("missing required Rikka shared attack-taxonomy/MEMORY.md")
	}
	rawTax, err := os.ReadFile(taxPath)
	if err != nil {
		return "", err
	}
	sections = append(sections, StripFrontmatter(string(rawTax)))
	return strings.Join(sections, "\n\n---\n\n"), nil
}

// SanitizeReadOnlyPath validates and normalizes a strictly read-only HTTP path.
// Returns ("", false) when blocked.
func SanitizeReadOnlyPath(rawPath string, allowedPrefixes []string) (string, bool) {
	candidate := strings.TrimSpace(rawPath)
	if candidate == "" || len(candidate) > 160 || controlRe.MatchString(candidate) {
		return "", false
	}

	decoded := candidate
	for i := 0; i < 3; i++ {
		nxt, err := url.PathUnescape(decoded)
		if err != nil {
			// Fallback: unescape valid %XX sequences manually like Python unquote
			nxt = decoded
		}
		if controlRe.MatchString(nxt) {
			return "", false
		}
		if nxt == decoded {
			break
		}
		decoded = nxt
	}

	if strings.Contains(decoded, "%") ||
		strings.Contains(decoded, "://") ||
		strings.Contains(decoded, `\`) ||
		strings.Contains(decoded, "?") ||
		strings.Contains(decoded, "#") ||
		strings.Contains(decoded, "//") {
		return "", false
	}

	if !strings.HasPrefix(decoded, "/") {
		decoded = "/" + decoded
	}
	if !cleanPathRe.MatchString(decoded) {
		return "", false
	}

	mutating, concats := loadMutatingRules()
	trimmed := strings.Trim(decoded, "/")
	if trimmed != "" {
		for _, segment := range strings.Split(trimmed, "/") {
			if segment == "." || segment == ".." {
				return "", false
			}
			camel := camelSplit1Re.ReplaceAllString(segment, "$1 $2")
			camel = camelSplit2Re.ReplaceAllString(camel, "$1 $2")
			for _, tok := range tokenSplitRe.Split(strings.ToLower(camel), -1) {
				if tok != "" && mutating[tok] {
					return "", false
				}
			}
			compact := strings.ToLower(nonAlnumRe.ReplaceAllString(segment, ""))
			for _, sub := range concats {
				if strings.Contains(compact, sub) {
					return "", false
				}
			}
		}
	}

	if allowedPrefixes != nil {
		matched := false
		for _, p := range allowedPrefixes {
			if p == "" {
				continue
			}
			base := strings.TrimRight(p, "/")
			if base == "" || decoded == base || strings.HasPrefix(decoded, base+"/") {
				matched = true
				break
			}
		}
		if !matched {
			return "", false
		}
	}

	return decoded, true
}

// IsNonGlobalIP returns true for any invalid, private, loopback, link-local, CGNAT,
// NAT64, documentation, multicast, IPv4-mapped non-global, or special-purpose IP.
func IsNonGlobalIP(ipStr string) bool {
	s := strings.TrimSpace(strings.Trim(ipStr, "[]"))
	if idx := strings.IndexByte(s, '%'); idx != -1 {
		s = s[:idx]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return true
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if !addr.IsGlobalUnicast() {
		return true
	}
	for _, pfx := range nonGlobalPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func isDisallowedTargetHost(host string) bool {
	if host == "localhost" || host == "localhost.localdomain" || host == "metadata.google.internal" {
		return true
	}
	if singleNumericRe.MatchString(host) {
		return true
	}
	if !strings.Contains(host, ":") && numericHostRe.MatchString(host) {
		if !canonicalIPv4Re.MatchString(host) {
			return true
		}
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return IsNonGlobalIP(host)
	}
	return false
}

// RequestDescriptor represents a validated, normalized read-only HTTP request.
type RequestDescriptor struct {
	Method          string   `json:"method"`
	URL             string   `json:"url"`
	Host            string   `json:"host"`
	Port            int      `json:"port"`
	Path            string   `json:"path"`
	FollowRedirects bool     `json:"follow_redirects"`
	PinnedIPs       []string `json:"pinned_ips"`
}

// DNSResolverFunc optionally overrides system DNS resolution (e.g. for deterministic DNS-rebinding tests).
type DNSResolverFunc func(ctx context.Context, host string) ([]string, error)

// TransportOptions configures optional DNS resolver and custom TLS trust roots for atomic requests.
type TransportOptions struct {
	Resolver       DNSResolverFunc
	RootCAs        *x509.CertPool
	IncludeRawBody bool
}

// ValidateRequestHeaders validates custom HTTP headers fail-closed against RFC 7230 and CRLF/NUL injection (RK-N04).
func ValidateRequestHeaders(headers map[string]string) (map[string]string, bool) {
	clean := make(map[string]string, len(headers))
	for hk, hv := range headers {
		if !headerNameRe.MatchString(hk) || headerBadValRe.MatchString(hv) {
			return nil, false
		}
		if strings.ToLower(hk) != "host" {
			clean[hk] = hv
		}
	}
	return clean, true
}

func normalizeKeySnake(key string) string {
	s := camelSplit1Re.ReplaceAllString(strings.TrimSpace(key), "${1}_${2}")
	s = camelSplit2Re.ReplaceAllString(s, "${1}_${2}")
	return strings.ToLower(strings.Trim(keySepRe.ReplaceAllString(s, "_"), "_"))
}

// IsSensitiveKey detects camelCase/snake_case/kebab-case sensitive credential keys while preserving safe audit metadata.
func IsSensitiveKey(key string) bool {
	norm := normalizeKeySnake(key)
	if norm == "" || safeAuditMetaKeys[norm] {
		return false
	}
	for _, sfx := range safeMetaSuffixes {
		if strings.HasSuffix(norm, sfx) {
			return false
		}
	}
	if sensitiveExactKeys[norm] {
		return true
	}
	rawParts := strings.Split(norm, "_")
	parts := make([]string, 0, len(rawParts))
	for _, p := range rawParts {
		if p != "" {
			parts = append(parts, p)
		}
	}
	n := len(parts)
	if n == 0 {
		return false
	}
	if sensitiveLastTokens[parts[n-1]] {
		return true
	}
	return n >= 2 && sensitiveLastPairs[parts[n-2]+"_"+parts[n-1]]
}

func shouldRedactSensitiveEntry(key string, value any) bool {
	if value == nil || !IsSensitiveKey(key) {
		return false
	}
	if _, isBool := value.(bool); isBool {
		norm := normalizeKeySnake(key)
		for _, pfx := range safeBoolPrefixes {
			if strings.HasPrefix(norm, pfx) {
				return false
			}
		}
	}
	return true
}

func validateReadOnlyRequestWithResolver(
	method string,
	rawURL string,
	allowedHosts []string,
	allowPrivateTargets bool,
	allowedPorts []int,
	resolveDNS bool,
	resolver DNSResolverFunc,
) (*RequestDescriptor, bool) {
	upperMethod := strings.ToUpper(strings.TrimSpace(method))
	if !allowedMethods[upperMethod] {
		return nil, false
	}

	hostAllow := make(map[string]bool, len(allowedHosts))
	for _, h := range allowedHosts {
		n := strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]"))
		if n != "" {
			hostAllow[n] = true
		}
	}
	portAllow := make(map[int]bool, len(allowedPorts))
	for _, p := range allowedPorts {
		portAllow[p] = true
	}
	if len(hostAllow) == 0 || len(portAllow) == 0 {
		return nil, false
	}

	trimmedURL := strings.TrimSpace(rawURL)
	if strings.Contains(trimmedURL, "#") {
		return nil, false
	}
	u, err := url.Parse(trimmedURL)
	if err != nil {
		return nil, false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, false
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, false
	}

	host := strings.ToLower(strings.Trim(u.Hostname(), "[]"))
	if host == "" || !hostAllow[host] {
		return nil, false
	}

	defaultPort := 80
	if scheme == "https" {
		defaultPort = 443
	}
	effectivePort := defaultPort
	if ps := u.Port(); ps != "" {
		p, err := strconv.Atoi(ps)
		if err != nil || p < 1 || p > 65535 {
			return nil, false
		}
		effectivePort = p
	}
	if !portAllow[effectivePort] {
		return nil, false
	}

	if !allowPrivateTargets && isDisallowedTargetHost(host) {
		return nil, false
	}

	pinnedIPs := make([]string, 0)
	if resolveDNS {
		var rawIPs []string
		if resolver != nil {
			resIPs, err := resolver(context.Background(), host)
			if err != nil || len(resIPs) == 0 {
				return nil, false
			}
			rawIPs = resIPs
		} else {
			ips, err := net.DefaultResolver.LookupIPAddr(context.Background(), host)
			if err != nil || len(ips) == 0 {
				return nil, false
			}
			rawIPs = make([]string, 0, len(ips))
			for _, ipAddr := range ips {
				rawIPs = append(rawIPs, ipAddr.IP.String())
			}
		}
		seen := make(map[string]bool, len(rawIPs))
		for _, rawIP := range rawIPs {
			s := strings.SplitN(strings.TrimSpace(rawIP), "%", 2)[0]
			if s == "" || (!allowPrivateTargets && IsNonGlobalIP(s)) {
				return nil, false
			}
			if !seen[s] {
				seen[s] = true
				pinnedIPs = append(pinnedIPs, s)
			}
		}
		if len(pinnedIPs) == 0 {
			return nil, false
		}
	}

	rawPath := u.EscapedPath()
	if rawPath == "" {
		rawPath = "/"
	}
	safePath := "/"
	if rawPath != "/" {
		var ok bool
		safePath, ok = SanitizeReadOnlyPath(rawPath, nil)
		if !ok {
			return nil, false
		}
	}

	hostFmt := host
	if strings.Contains(host, ":") {
		hostFmt = "[" + host + "]"
	}
	portSuffix := ""
	if effectivePort != defaultPort {
		portSuffix = ":" + strconv.Itoa(effectivePort)
	}

	return &RequestDescriptor{
		Method:          upperMethod,
		URL:             fmt.Sprintf("%s://%s%s%s", scheme, hostFmt, portSuffix, safePath),
		Host:            host,
		Port:            effectivePort,
		Path:            safePath,
		FollowRedirects: false,
		PinnedIPs:       pinnedIPs,
	}, true
}

// ValidateReadOnlyRequest enforces method, allowlist, port, SSRF IP, and read-only path rules.
func ValidateReadOnlyRequest(
	method string,
	rawURL string,
	allowedHosts []string,
	allowPrivateTargets bool,
	allowedPorts []int,
	resolveDNS bool,
) (*RequestDescriptor, bool) {
	return validateReadOnlyRequestWithResolver(method, rawURL, allowedHosts, allowPrivateTargets, allowedPorts, resolveDNS, nil)
}

// RedactSecrets deterministically masks private keys, tokens, credentials, and DSNs.
func RedactSecrets(text string) string {
	if text == "" {
		return ""
	}
	out := text
	for _, pat := range secretPatterns {
		out = pat.Re.ReplaceAllString(out, pat.Repl)
	}
	return out
}

func sanitizeTextScalar(text string, maxLength int) string {
	clean := smugglingRe.ReplaceAllString(text, "")
	runes := []rune(clean)
	if len(runes) > maxLength {
		clean = string(runes[:maxLength]) + "...[TRUNCATED]"
	}
	clean = telemetryTagRe.ReplaceAllString(clean, "[ESCAPED_TELEMETRY_TAG]")
	clean = extImgRe.ReplaceAllString(clean, "[STRIPPED_EXTERNAL_IMAGE]")
	clean = refImgRe.ReplaceAllString(clean, "[STRIPPED_REFERENCE_IMAGE]")
	clean = refLinkRe.ReplaceAllString(clean, "[STRIPPED_REFERENCE_LINK]")
	clean = htmlImgRe.ReplaceAllString(clean, "[STRIPPED_HTML_IMAGE]")
	return RedactSecrets(clean)
}

// SanitizeStructure recursively strips smuggling chars, image beacons, and secrets from JSON-like trees.
func SanitizeStructure(value any, maxFieldLength, maxDepth, depth, maxArrayItems, maxObjectKeys int) any {
	if depth > maxDepth {
		return "[TRUNCATED_MAX_DEPTH]"
	}
	switch typed := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for k := range typed {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make(map[string]any, len(keys))
		for idx, k := range keys {
			if idx >= maxObjectKeys {
				out["_truncated_keys"] = true
				break
			}
			v := typed[k]
			if shouldRedactSensitiveEntry(k, v) {
				out[k] = "[REDACTED]"
			} else {
				cleanK := sanitizeTextScalar(k, 256)
				out[cleanK] = SanitizeStructure(v, maxFieldLength, maxDepth, depth+1, maxArrayItems, maxObjectKeys)
			}
		}
		return out
	case []any:
		limit := len(typed)
		if limit > maxArrayItems {
			limit = maxArrayItems
		}
		out := make([]any, 0, limit+1)
		for i := 0; i < limit; i++ {
			out = append(out, SanitizeStructure(typed[i], maxFieldLength, maxDepth, depth+1, maxArrayItems, maxObjectKeys))
		}
		if len(typed) > maxArrayItems {
			out = append(out, "...[TRUNCATED_ARRAY_ITEMS]")
		}
		return out
	case string:
		return sanitizeTextScalar(typed, maxFieldLength)
	default:
		return value
	}
}

func truncateUTF8Bytes(b []byte, limit int) string {
	if limit <= 0 {
		return ""
	}
	if len(b) <= limit {
		return string(b)
	}
	cut := b[:limit]
	for len(cut) > 0 && !utf8.Valid(cut) {
		cut = cut[:len(cut)-1]
	}
	return string(cut)
}

func marshalNoEscape(v any, indent bool) ([]byte, error) {
	var sb strings.Builder
	enc := json.NewEncoder(&sb)
	enc.SetEscapeHTML(false)
	if indent {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return []byte(strings.TrimSuffix(sb.String(), "\n")), nil
}

// WrapUntrustedTelemetry isolates sanitized telemetry inside an XML fence enforcing a strict UTF-8 byte cap.
func WrapUntrustedTelemetry(telemetry map[string]any, maxPayloadBytes, maxFieldLength int, sessionNonce string) (string, error) {
	if maxPayloadBytes <= 0 {
		maxPayloadBytes = 65536
	}
	if maxFieldLength <= 0 {
		maxFieldLength = 4096
	}
	tagName := "untrusted_target_telemetry"
	if sessionNonce != "" {
		if !sessionNonceRe.MatchString(sessionNonce) {
			return "", errors.New("invalid session_nonce format")
		}
		tagName = tagName + "_" + sessionNonce
	}

	sanitized := SanitizeStructure(telemetry, maxFieldLength, 12, 0, 50, 60)
	encoded, err := marshalNoEscape(sanitized, true)
	if err != nil {
		return "", err
	}
	serialized := string(encoded)

	if len(encoded) > maxPayloadBytes {
		compact, err := marshalNoEscape(sanitized, false)
		if err != nil {
			return "", err
		}
		if len(compact) <= maxPayloadBytes {
			serialized = string(compact)
		} else {
			budget := maxPayloadBytes - 140
			if budget < 16 {
				budget = 16
			}
			for {
				preview := truncateUTF8Bytes(compact, budget)
				wrapper := map[string]any{
					"_truncated":        true,
					"original_bytes":    len(encoded),
					"max_payload_bytes": maxPayloadBytes,
					"preview":           preview,
				}
				cand, err := marshalNoEscape(wrapper, false)
				if err != nil {
					return "", err
				}
				if len(cand) <= maxPayloadBytes || budget <= 0 {
					serialized = string(cand)
					break
				}
				overshoot := len(cand) - maxPayloadBytes
				step := overshoot
				if step < 16 {
					step = 16
				}
				budget -= step
				if budget < 0 {
					budget = 0
				}
			}
		}
	}

	return fmt.Sprintf("<%s>\n%s\n</%s>", tagName, serialized, tagName), nil
}

// PostureFinding represents the minimal deterministic fields required to derive Hard-Cap flags.
type PostureFinding struct {
	Severity   string   `json:"severity"`
	Confidence string   `json:"confidence"`
	Verified   bool     `json:"verified"`
	KEV        bool     `json:"kev"`
	Tags       []string `json:"tags"`
}

// HardCap records a deterministic posture score ceiling triggered by verified evidence or coverage.
type HardCap struct {
	CapID    string `json:"cap_id"`
	MaxScore int    `json:"max_score"`
	Reason   string `json:"reason"`
}

// PostureResult is the deterministic output of CalculatePostureScore.
type PostureResult struct {
	PolicyVersion     string              `json:"policy_version"`
	OverallScore      *float64            `json:"overall_score"`
	Grade             string              `json:"grade"`
	Coverage          float64             `json:"coverage"`
	Domains           map[string]*float64 `json:"domains"`
	UnassessedDomains []string            `json:"unassessed_domains"`
	OutOfScopeDomains []string            `json:"out_of_scope_domains"`
	TriggeredHardCaps []HardCap           `json:"triggered_hard_caps"`
}

func scoreToGrade(score float64) string {
	switch {
	case score >= 95.0:
		return "A+"
	case score >= 88.0:
		return "A"
	case score >= 78.0:
		return "B"
	case score >= 65.0:
		return "C"
	case score >= 50.0:
		return "D"
	default:
		return "F"
	}
}

// DerivePostureFlags deterministically computes Hard-Cap flags from verified findings only.
func DerivePostureFlags(findings []PostureFinding) map[string]bool {
	flags := map[string]bool{
		"unpatched_kev_high_confidence":     false,
		"verified_critical_high_confidence": false,
		"public_oob_mgmt_or_db":             false,
		"verified_high_high_confidence":     false,
		"client_secret_or_writable_upload":  false,
	}
	verifiedMedium := 0
	for _, f := range findings {
		if !f.Verified {
			continue
		}
		sev := strings.ToLower(f.Severity)
		highConf := strings.ToLower(f.Confidence) == "high"
		tagSet := make(map[string]bool, len(f.Tags))
		for _, t := range f.Tags {
			tagSet[t] = true
		}
		if highConf && (f.KEV || tagSet["unpatched_kev"]) {
			flags["unpatched_kev_high_confidence"] = true
		}
		if highConf && (sev == "critical" || tagSet["exposed_sensitive_artifact"]) {
			flags["verified_critical_high_confidence"] = true
		}
		if tagSet["public_oob_mgmt"] || tagSet["public_database"] {
			flags["public_oob_mgmt_or_db"] = true
		}
		if highConf && sev == "high" {
			flags["verified_high_high_confidence"] = true
		}
		if tagSet["client_bundle_secret"] || tagSet["writable_upload"] {
			flags["client_secret_or_writable_upload"] = true
		}
		if sev == "medium" {
			verifiedMedium++
		}
	}
	if verifiedMedium >= 2 {
		flags["client_secret_or_writable_upload"] = true
	}
	return flags
}

// CalculatePostureScore computes the evidence-based 6-domain security posture score and grade.
// Pass a nil slice in domainChecks["capacity_resilience"] (key present with nil value) to mark out-of-scope.
func CalculatePostureScore(
	domainChecks map[string][]string,
	rootReachable bool,
	flags map[string]bool,
	findings []PostureFinding,
) PostureResult {
	activeFlags := DerivePostureFlags(findings)
	for k, v := range flags {
		if v {
			activeFlags[k] = true
		}
	}

	domainsOut := make(map[string]*float64, len(domainWeights))
	unassessed := make([]string, 0)
	outOfScope := make([]string, 0)
	earnedPoints := 0.0
	activeMax := 0
	assessedMax := 0

	for _, dom := range domainWeights {
		checks, keyPresent := domainChecks[dom.ID]
		if dom.ID == "capacity_resilience" && keyPresent && checks == nil {
			domainsOut[dom.ID] = nil
			outOfScope = append(outOfScope, dom.ID)
			continue
		}

		activeMax += dom.MaxPoints

		if dom.ID == "http_headers_cookies" && !rootReachable {
			z := 0.0
			domainsOut[dom.ID] = &z
			assessedMax += dom.MaxPoints
			continue
		}

		inScope := make([]string, 0, len(checks))
		hasEvidence := false
		for _, st := range checks {
			if st == "not_applicable" {
				continue
			}
			inScope = append(inScope, st)
			if st == "pass" || st == "fail" {
				hasEvidence = true
			}
		}

		if !hasEvidence {
			if !rootReachable {
				z := 0.0
				domainsOut[dom.ID] = &z
				assessedMax += dom.MaxPoints
			} else {
				domainsOut[dom.ID] = nil
				unassessed = append(unassessed, dom.ID)
			}
			continue
		}

		passed := 0
		for _, st := range inScope {
			if st == "pass" {
				passed++
			}
		}
		sc := math.Round((float64(passed)/float64(len(inScope)))*float64(dom.MaxPoints)*10.0) / 10.0
		domainsOut[dom.ID] = &sc
		earnedPoints += sc
		assessedMax += dom.MaxPoints
	}

	coverage := 0.0
	if activeMax > 0 {
		coverage = float64(assessedMax) / float64(activeMax)
	}
	var overall *float64
	if assessedMax > 0 {
		val := math.Round((earnedPoints/float64(assessedMax))*1000.0) / 10.0
		overall = &val
	}

	hardCaps := make([]HardCap, 0)
	if activeFlags["unpatched_kev_high_confidence"] || activeFlags["verified_critical_high_confidence"] {
		hardCaps = append(hardCaps, HardCap{
			CapID:    "HC-KEV-OR-CRITICAL",
			MaxScore: 49,
			Reason:   "Confirmed unpatched CISA KEV or verified Critical exposure (Confidence: High).",
		})
	}
	if activeFlags["public_oob_mgmt_or_db"] || activeFlags["verified_high_high_confidence"] {
		hardCaps = append(hardCaps, HardCap{
			CapID:    "HC-OOB-MGMT-OR-HIGH",
			MaxScore: 64,
			Reason:   "Public out-of-band management/database exposure or verified High finding.",
		})
	}
	if activeFlags["client_secret_or_writable_upload"] {
		hardCaps = append(hardCaps, HardCap{
			CapID:    "HC-VENDOR-NEGLIGENCE",
			MaxScore: 77,
			Reason:   "Verified client-bundle secret leak, writable upload path, or multiple Medium findings.",
		})
	}
	evidenceCapTriggered := len(hardCaps) > 0
	if overall != nil && coverage < 0.9 {
		hardCaps = append(hardCaps, HardCap{
			CapID:    "HC-INSUFFICIENT-COVERAGE",
			MaxScore: 94,
			Reason:   "Less than 90% of in-scope domain weight has pass/fail evidence; A+ is unavailable.",
		})
	}

	if overall != nil {
		for _, c := range hardCaps {
			if *overall > float64(c.MaxScore) {
				v := float64(c.MaxScore)
				overall = &v
			}
		}
	}

	grade := "UNASSESSED"
	if overall != nil && (coverage >= 0.5 || evidenceCapTriggered) {
		grade = scoreToGrade(*overall)
	}

	return PostureResult{
		PolicyVersion:     PolicyVersion,
		OverallScore:      overall,
		Grade:             grade,
		Coverage:          math.Round(coverage*1000.0) / 1000.0,
		Domains:           domainsOut,
		UnassessedDomains: unassessed,
		OutOfScopeDomains: outOfScope,
		TriggeredHardCaps: hardCaps,
	}
}

func parseRFC3339Strict(raw any) (time.Time, bool) {
	s, ok := raw.(string)
	if !ok || !rfc3339Re.MatchString(s) {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// ValidateScope validates runtime Rules of Engagement (RoE) scope invariants.
func ValidateScope(scope map[string]any, nowRFC3339 string) []string {
	errs := make([]string, 0)
	required := []string{
		"scope_id", "roe_reference", "authorized_by", "valid_from", "valid_until",
		"environment", "probing_mode", "authorized_hosts", "allowed_ports", "follow_redirects",
	}
	for _, k := range required {
		if _, exists := scope[k]; !exists {
			errs = append(errs, "missing:"+k)
		}
	}
	if len(errs) > 0 {
		return errs
	}

	start, okStart := parseRFC3339Strict(scope["valid_from"])
	end, okEnd := parseRFC3339Strict(scope["valid_until"])
	if !okStart {
		errs = append(errs, "invalid:valid_from")
	}
	if !okEnd {
		errs = append(errs, "invalid:valid_until")
	}
	if okStart && okEnd {
		if !end.After(start) {
			errs = append(errs, "window:valid_until_not_after_valid_from")
		}
		var current time.Time
		if nowRFC3339 == "" {
			current = time.Now().UTC()
		} else {
			var okNow bool
			current, okNow = parseRFC3339Strict(nowRFC3339)
			if !okNow {
				errs = append(errs, "invalid:now")
			}
		}
		if !current.IsZero() {
			if current.Before(start) {
				errs = append(errs, "window:not_yet_valid")
			} else if current.After(end) {
				errs = append(errs, "window:expired")
			}
		}
	}

	env, _ := scope["environment"].(string)
	switch env {
	case "Production", "Staging", "UAT", "Development":
	default:
		errs = append(errs, "invalid:environment")
	}

	mode, _ := scope["probing_mode"].(string)
	if mode != "passive_only" && mode != "active_readonly" {
		errs = append(errs, "invalid:probing_mode")
	}

	fr, frOk := scope["follow_redirects"].(bool)
	if !frOk || fr {
		errs = append(errs, "invalid:follow_redirects_must_be_false")
	}

	hosts, okHosts := extractStringSlice(scope["authorized_hosts"])
	if !okHosts || len(hosts) == 0 {
		errs = append(errs, "invalid:authorized_hosts")
	} else {
		for _, h := range hosts {
			if strings.TrimSpace(h) == "" {
				errs = append(errs, "invalid:authorized_hosts")
				break
			}
		}
	}

	ports, okPorts := extractPortSlice(scope["allowed_ports"])
	if !okPorts || len(ports) == 0 {
		errs = append(errs, "invalid:allowed_ports")
	}

	if stressEnabled, ok := scope["stress_testing_enabled"].(bool); ok && stressEnabled {
		kill, okKill := scope["stress_kill_switch"].(map[string]any)
		abortVal, _ := kill["abort_on_breach"].(bool)
		if !okKill || !abortVal {
			errs = append(errs, "stress:kill_switch_required")
		} else if env == "Production" {
			mwVal, _ := kill["maintenance_window_approved"].(bool)
			if !mwVal {
				errs = append(errs, "stress:production_maintenance_window_not_approved")
			}
		}
	}

	return errs
}

func extractStringSlice(raw any) ([]string, bool) {
	switch v := raw.(type) {
	case []string:
		return v, true
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

func extractPortSlice(raw any) ([]int, bool) {
	switch v := raw.(type) {
	case []int:
		for _, p := range v {
			if p < 1 || p > 65535 {
				return nil, false
			}
		}
		return v, true
	case []any:
		out := make([]int, 0, len(v))
		for _, item := range v {
			switch num := item.(type) {
			case float64:
				if num != math.Trunc(num) || num < 1 || num > 65535 {
					return nil, false
				}
				out = append(out, int(num))
			case int:
				if num < 1 || num > 65535 {
					return nil, false
				}
				out = append(out, num)
			default:
				return nil, false
			}
		}
		return out, true
	default:
		return nil, false
	}
}

func scopeAllowsRequestWithResolver(scope map[string]any, method, rawURL, nowRFC3339 string, resolveDNS bool, resolver DNSResolverFunc) (*RequestDescriptor, bool) {
	if len(ValidateScope(scope, nowRFC3339)) > 0 {
		return nil, false
	}
	if mode, _ := scope["probing_mode"].(string); mode != "active_readonly" {
		return nil, false
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, false
	}
	if rawPrefixes, hasPfx := scope["allowed_path_prefixes"]; hasPfx && rawPrefixes != nil {
		prefixes, ok := extractStringSlice(rawPrefixes)
		if ok && len(prefixes) > 0 {
			p := u.EscapedPath()
			if p == "" {
				p = "/"
			}
			if _, okPath := SanitizeReadOnlyPath(p, prefixes); !okPath {
				return nil, false
			}
		}
	}

	hosts, _ := extractStringSlice(scope["authorized_hosts"])
	ports, _ := extractPortSlice(scope["allowed_ports"])
	allowPriv, _ := scope["allow_private_targets"].(bool)

	return validateReadOnlyRequestWithResolver(method, rawURL, hosts, allowPriv, ports, resolveDNS, resolver)
}

// ScopeAllowsRequest is the fail-closed gate combining ValidateScope and ValidateReadOnlyRequest.
func ScopeAllowsRequest(scope map[string]any, method, rawURL, nowRFC3339 string, resolveDNS bool) (*RequestDescriptor, bool) {
	return scopeAllowsRequestWithResolver(scope, method, rawURL, nowRFC3339, resolveDNS, nil)
}

// ScopeAllowsAndResolveRequest enforces ScopeAllowsRequest with mandatory DNS resolution and IP pinning.
func ScopeAllowsAndResolveRequest(scope map[string]any, method, rawURL, nowRFC3339 string) (*RequestDescriptor, bool) {
	return scopeAllowsRequestWithResolver(scope, method, rawURL, nowRFC3339, true, nil)
}

// ScopedHTTPResponse holds the verified result and dual-hash chain-of-custody from ExecuteScopedReadOnlyRequest.
type ScopedHTTPResponse struct {
	URL              string            `json:"url"`
	Method           string            `json:"method"`
	Host             string            `json:"host"`
	Port             int               `json:"port"`
	PinnedIP         string            `json:"pinned_ip"`
	FollowedRedirect bool              `json:"followed_redirect"`
	StatusCode       int               `json:"status_code"`
	Headers          map[string]string `json:"headers"`
	Body             string            `json:"body"`
	RedactedBody     string            `json:"redacted_body"`
	RawBodyIncluded  bool              `json:"raw_body_included"`
	RawSHA256        string            `json:"raw_sha256"`
	RedactedSHA256   string            `json:"redacted_sha256"`
}

// ExecuteScopedReadOnlyRequest is the atomic fail-closed secure HTTP transport adapter (RK-N01).
func ExecuteScopedReadOnlyRequest(
	scope map[string]any,
	method string,
	rawURL string,
	timeout time.Duration,
	maxBytes int64,
	nowRFC3339 string,
	extraHeaders map[string]string,
) (*ScopedHTTPResponse, bool) {
	return ExecuteScopedReadOnlyRequestWithOptions(scope, method, rawURL, timeout, maxBytes, nowRFC3339, extraHeaders, TransportOptions{})
}

// ExecuteScopedReadOnlyRequestWithOptions executes an atomic fail-closed read-only HTTP/HTTPS request
// with optional custom DNS resolver hook and TLS trust roots.
func ExecuteScopedReadOnlyRequestWithOptions(
	scope map[string]any,
	method string,
	rawURL string,
	timeout time.Duration,
	maxBytes int64,
	nowRFC3339 string,
	extraHeaders map[string]string,
	opts TransportOptions,
) (*ScopedHTTPResponse, bool) {
	validatedHeaders, okHdr := ValidateRequestHeaders(extraHeaders)
	if !okHdr {
		return nil, false
	}

	desc, ok := scopeAllowsRequestWithResolver(scope, method, rawURL, nowRFC3339, true, opts.Resolver)
	if !ok || desc == nil || len(desc.PinnedIPs) == 0 {
		return nil, false
	}

	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if maxBytes <= 0 {
		maxBytes = 65536
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	for _, pinnedIP := range desc.PinnedIPs {
		if ctx.Err() != nil {
			return nil, false
		}
		pinnedAddr := net.JoinHostPort(pinnedIP, strconv.Itoa(desc.Port))
		dialer := &net.Dialer{}

		transport := &http.Transport{
			Proxy: nil, // Immune to ambient HTTP_PROXY / HTTPS_PROXY env vars
			DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(dctx, "tcp", pinnedAddr)
			},
			TLSClientConfig: &tls.Config{
				ServerName: desc.Host,
				MinVersion: tls.VersionTLS12,
				RootCAs:    opts.RootCAs,
			},
			TLSHandshakeTimeout: timeout,
			DisableKeepAlives:   true,
			DisableCompression:  true, // Keep raw wire bytes consistent with Python/PHP/TS for raw_sha256 parity
		}

		client := &http.Client{
			Transport: transport,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}

		req, err := http.NewRequestWithContext(ctx, desc.Method, desc.URL, nil)
		if err != nil {
			transport.CloseIdleConnections()
			return nil, false
		}
		req.Header.Set("User-Agent", "RikkaGuard/"+PolicyVersion)
		req.Header.Set("Connection", "close")
		for hk, hv := range validatedHeaders {
			req.Header.Set(hk, hv)
		}

		resp, err := client.Do(req)
		if err != nil {
			transport.CloseIdleConnections()
			var certErr x509.UnknownAuthorityError
			var hostErr x509.HostnameError
			var certInvalid x509.CertificateInvalidError
			if errors.As(err, &certErr) || errors.As(err, &hostErr) || errors.As(err, &certInvalid) {
				return nil, false
			}
			continue
		}

		rawBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
		_ = resp.Body.Close()
		transport.CloseIdleConnections()
		if readErr != nil {
			if ctx.Err() != nil {
				return nil, false
			}
			continue
		}

		respHeaders := make(map[string]string, len(resp.Header))
		for k, vals := range resp.Header {
			respHeaders[strings.ToLower(k)] = strings.Join(vals, ", ")
		}

		rawBody := string(rawBytes)
		redactedBody := RedactSecrets(rawBody)
		rawSum := sha256.Sum256(rawBytes)
		redactedSum := sha256.Sum256([]byte(redactedBody))
		outBody := redactedBody
		if opts.IncludeRawBody {
			outBody = rawBody
		}

		return &ScopedHTTPResponse{
			URL:              desc.URL,
			Method:           desc.Method,
			Host:             desc.Host,
			Port:             desc.Port,
			PinnedIP:         pinnedIP,
			FollowedRedirect: false,
			StatusCode:       resp.StatusCode,
			Headers:          respHeaders,
			Body:             outBody,
			RedactedBody:     redactedBody,
			RawBodyIncluded:  opts.IncludeRawBody,
			RawSHA256:        hex.EncodeToString(rawSum[:]),
			RedactedSHA256:   hex.EncodeToString(redactedSum[:]),
		}, true
	}

	return nil, false
}

// CanaryResponse models a collected HTTP probe response for Soft-200 baseline matching.
type CanaryResponse struct {
	StatusCode int               `json:"status_code"`
	Headers    map[string]string `json:"headers"`
	Body       string            `json:"body"`
}

// Soft404Baseline holds normalized hashes, lengths, and HTML titles of nonexistent canary paths.
type Soft404Baseline struct {
	RawHashes       []string `json:"raw_hashes"`
	NormHashes      []string `json:"norm_hashes"`
	Lengths         []int    `json:"lengths"`
	Titles          []string `json:"titles"`
	CanariesHTTP200 int      `json:"canaries_http_200"`
}

// NormalizeBodyForCanary strips dynamic hex, UUID, and timestamp tokens for Soft-200 comparison.
func NormalizeBodyForCanary(body string) string {
	s := canaryHexRe.ReplaceAllString(body, "<HEX>")
	s = canaryUUIDRe.ReplaceAllString(s, "<UUID>")
	s = canaryTSRe.ReplaceAllString(s, "<TS>")
	return strings.TrimSpace(wsCollapseRe.ReplaceAllString(s, " "))
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// BuildSoft404Baseline constructs a Dual-Canary Soft-200 fingerprint baseline.
func BuildSoft404Baseline(canaries []CanaryResponse, rootHTML string) Soft404Baseline {
	rawSet := make(map[string]bool)
	normSet := make(map[string]bool)
	titleSet := make(map[string]bool)
	lengths := make([]int, 0)
	canaries200 := 0

	register := func(sample string, isCanary bool) {
		if sample == "" {
			return
		}
		rawSet[sha256Hex(sample)] = true
		normSet[sha256Hex(NormalizeBodyForCanary(sample))] = true
		if isCanary {
			lengths = append(lengths, len(sample))
			if m := htmlTitleRe.FindStringSubmatch(sample); len(m) > 1 {
				t := strings.ToLower(strings.TrimSpace(wsCollapseRe.ReplaceAllString(m[1], " ")))
				if t != "" {
					titleSet[t] = true
				}
			}
		}
	}

	if rootHTML != "" {
		register(rootHTML, false)
	}
	for _, c := range canaries {
		if c.StatusCode == 200 {
			canaries200++
			register(c.Body, true)
		}
	}

	sortedKeys := func(m map[string]bool) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}

	return Soft404Baseline{
		RawHashes:       sortedKeys(rawSet),
		NormHashes:      sortedKeys(normSet),
		Lengths:         lengths,
		Titles:          sortedKeys(titleSet),
		CanariesHTTP200: canaries200,
	}
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

// IsSoft200FalsePositive returns true if a response should be rejected as non-200 or Soft-200 catch-all.
func IsSoft200FalsePositive(response CanaryResponse, baseline Soft404Baseline, expectNonHTML bool) bool {
	if response.StatusCode != 200 || response.Body == "" {
		return true
	}
	if containsStr(baseline.RawHashes, sha256Hex(response.Body)) {
		return true
	}
	if containsStr(baseline.NormHashes, sha256Hex(NormalizeBodyForCanary(response.Body))) {
		return true
	}

	contentType := ""
	for k, v := range response.Headers {
		if strings.ToLower(k) == "content-type" {
			contentType = strings.ToLower(v)
			break
		}
	}
	startsHTML := htmlShellRe.MatchString(response.Body)
	if expectNonHTML && startsHTML {
		return true
	}

	if baseline.CanariesHTTP200 > 0 && (startsHTML || strings.Contains(contentType, "text/html")) {
		for _, cLen := range baseline.Lengths {
			if cLen <= 0 {
				continue
			}
			tol := int(math.Round(float64(cLen) * 0.05))
			if tol < 64 {
				tol = 64
			}
			diff := len(response.Body) - cLen
			if diff < 0 {
				diff = -diff
			}
			if diff <= tol {
				return true
			}
		}
		if m := htmlTitleRe.FindStringSubmatch(response.Body); len(m) > 1 {
			t := strings.ToLower(strings.TrimSpace(wsCollapseRe.ReplaceAllString(m[1], " ")))
			if t != "" && containsStr(baseline.Titles, t) {
				return true
			}
		}
	}

	return false
}

// ExportSarif builds an OASIS SARIF v2.1.0 report document from canonical Rikka findings.
func ExportSarif(findings []map[string]any, toolName, toolVersion, targetURI string) map[string]any {
	if toolName == "" {
		toolName = "Rikka"
	}
	if toolVersion == "" {
		toolVersion = PolicyVersion
	}
	if targetURI == "" {
		targetURI = "https://target.example"
	}

	levelMap := map[string]string{
		"critical":      "error",
		"high":          "error",
		"medium":        "warning",
		"low":           "note",
		"informational": "note",
	}

	rulesOrder := make([]string, 0)
	rulesMap := make(map[string]map[string]any)
	results := make([]map[string]any, 0, len(findings))

	strOr := func(m map[string]any, key, fallback string) string {
		if v, ok := m[key].(string); ok && v != "" {
			return v
		}
		return fallback
	}
	truncStr := func(s string, max int) string {
		r := []rune(s)
		if len(r) > max {
			return string(r[:max])
		}
		return s
	}

	for i, f := range findings {
		idx := i + 1
		sev := strOr(f, "severity", "Informational")
		ruleID := strOr(f, "control_id", strOr(f, "cwe_id", strOr(f, "finding_id", fmt.Sprintf("RIKKA-FINDING-%d", idx))))
		title := strOr(f, "title", ruleID)
		remediation := strOr(f, "remediation", "Apply vendor/OWASP hardening guidance.")

		tags := []string{"security", "non-destructive"}
		if cwe, ok := f["cwe_id"].(string); ok && cwe != "" {
			tags = append(tags, cwe)
		}
		if ctrl, ok := f["control_id"].(string); ok && ctrl != "" {
			tags = append(tags, ctrl)
		}

		cvssVal, hasCvss := f["cvss_v31_score"].(float64)
		if !hasCvss {
			if ci, ok := f["cvss_v31_score"].(int); ok {
				cvssVal = float64(ci)
				hasCvss = true
			}
		}

		if _, exists := rulesMap[ruleID]; !exists {
			ruleProps := map[string]any{"tags": tags}
			if hasCvss {
				ruleProps["security-severity"] = fmt.Sprintf("%.1f", cvssVal)
			}
			rName := sarifRuleName.ReplaceAllString(ruleID, "")
			if rName == "" {
				rName = fmt.Sprintf("Rule%d", idx)
			}
			rulesOrder = append(rulesOrder, ruleID)
			rulesMap[ruleID] = map[string]any{
				"id":               ruleID,
				"name":             rName,
				"shortDescription": map[string]any{"text": truncStr(title, 240)},
				"help":             map[string]any{"text": truncStr(remediation, 2000)},
				"properties":       ruleProps,
			}
		}

		var locations []map[string]any
		if wb, ok := f["whitebox_witness"].(map[string]any); ok {
			if fp, okFP := wb["file_path"].(string); okFP && fp != "" {
				startLine := 1
				if ls, okLS := wb["line_start"].(float64); okLS && int(ls) > 1 {
					startLine = int(ls)
				} else if lsI, okLSI := wb["line_start"].(int); okLSI && lsI > 1 {
					startLine = lsI
				}
				region := map[string]any{"startLine": startLine}
				if le, okLE := wb["line_end"].(float64); okLE && int(le) >= startLine {
					region["endLine"] = int(le)
				} else if leI, okLEI := wb["line_end"].(int); okLEI && leI >= startLine {
					region["endLine"] = leI
				}
				locations = []map[string]any{
					{
						"physicalLocation": map[string]any{
							"artifactLocation": map[string]any{"uri": fp},
							"region":           region,
						},
					},
				}
			}
		}
		if len(locations) == 0 {
			locations = []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{"uri": targetURI},
					},
				},
			}
		}

		resProps := map[string]any{
			"finding_id":     strOr(f, "finding_id", fmt.Sprintf("F-%03d", idx)),
			"severity":       sev,
			"evidence_state": strOr(f, "evidence_state", "observed"),
			"confidence":     strOr(f, "confidence", "Medium"),
		}
		if hasCvss {
			resProps["cvss_v31_score"] = math.Round(cvssVal*10.0) / 10.0
		}
		if wb, ok := f["whitebox_witness"].(map[string]any); ok {
			resProps["guard_status"] = strOr(wb, "guard_status", "absent")
			resProps["commit_sha"] = strOr(wb, "commit_sha", "")
		}

		lvl := levelMap[strings.ToLower(sev)]
		if lvl == "" {
			lvl = "note"
		}

		results = append(results, map[string]any{
			"ruleId":     ruleID,
			"level":      lvl,
			"message":    map[string]any{"text": truncStr(title+" — "+remediation, 1000)},
			"locations":  locations,
			"properties": resProps,
		})
	}

	rulesList := make([]map[string]any, 0, len(rulesOrder))
	for _, id := range rulesOrder {
		rulesList = append(rulesList, rulesMap[id])
	}

	return map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           toolName,
						"version":        toolVersion,
						"informationUri": "https://github.com/ubenwisnu/rikka",
						"rules":          rulesList,
					},
				},
				"results": results,
			},
		},
	}
}

// MaturitySignals holds deterministic technical inputs for RIKKA-ARCH-01 4-Dimensional Fair Security Evaluation.
type MaturitySignals struct {
	TargetType                     string   `json:"target_type"`
	FilesScanned                   int      `json:"files_scanned"`
	EndpointsCount                 int      `json:"endpoints_count"`
	HasDatabase                    bool     `json:"has_database"`
	HasAuth                        bool     `json:"has_auth"`
	HasMultiRole                   bool     `json:"has_multi_role"`
	HasExternalIntegrations        bool     `json:"has_external_integrations"`
	ModernSupportedFramework       bool     `json:"modern_supported_framework"`
	OrmOrPreparedStatements        bool     `json:"orm_or_prepared_statements"`
	StructuredValidationLayer      bool     `json:"structured_validation_layer"`
	ZeroHardcodedSecretsOrDebug    bool     `json:"zero_hardcoded_secrets_or_debug"`
	OutputEscapingAndSafeSinks     bool     `json:"output_escaping_and_safe_sinks"`
	AuthEnforcedOnProtectedRoutes  bool     `json:"auth_enforced_on_protected_routes"`
	SessionRotationAndCookieFlags  bool     `json:"session_rotation_and_cookie_flags"`
	MultiRoleRbacPolicyVerified    bool     `json:"multi_role_rbac_policy_verified"`
	SsoOauthPkceOrMfaPasskey       bool     `json:"sso_oauth_pkce_or_mfa_passkey"`
	ActiveRateLimitingVerified     bool     `json:"active_rate_limiting_verified"`
	CsrfProtectionVerified         bool     `json:"csrf_protection_verified"`
	WafIpsOrStrictProxyTrust       bool     `json:"waf_ips_or_strict_proxy_trust"`
	UploadBoundaryValidated        bool     `json:"upload_boundary_validated"`
	AuditLogAndTxIntegrity         bool     `json:"audit_log_and_tx_integrity"`
	SupportedRuntimeAndFramework   bool     `json:"supported_runtime_and_framework"`
	SupportedDatabaseAndCache      bool     `json:"supported_database_and_cache"`
	ManagedLockfileSbom            bool     `json:"managed_lockfile_sbom"`
	ZeroUnpatchedKevOrCriticalCve  bool     `json:"zero_unpatched_kev_or_critical_cve"`
	TlsAndDnsHardened              bool     `json:"tls_and_dns_hardened"`
	StressStableUnderLoad          bool     `json:"stress_stable_under_load"`
	CacheControlNoStoreVerified    bool     `json:"cache_control_no_store_verified"`
	CriticalFindings               int      `json:"critical_findings"`
	HighFindings                   int      `json:"high_findings"`
	MediumFindings                 int      `json:"medium_findings"`
	SystemicSqliFiles              int      `json:"systemic_sqli_files"`
	OneShotCompromiseVectors       int      `json:"one_shot_compromise_vectors"`
	AntiPatterns                   []string `json:"anti_patterns"`
}

// EngineeringMaturityPillars holds the 4 x 25-point engineering maturity pillar scores.
type EngineeringMaturityPillars struct {
	ArchitectureCodeHygiene   int `json:"architecture_code_hygiene"`
	IdentityAccessEngineering int `json:"identity_access_engineering"`
	ActiveDefenseIntegrity    int `json:"active_defense_integrity"`
	SupplyChainLifecycle      int `json:"supply_chain_lifecycle"`
}

// AutomatedThreatPillars holds the 4 x 25-point automated-threat resilience pillar scores.
type AutomatedThreatPillars struct {
	ZeroOneShotExposure        int `json:"zero_one_shot_exposure"`
	AntiAutomationControls     int `json:"anti_automation_controls"`
	BlastRadiusContainment     int `json:"blast_radius_containment"`
	CryptoSupplyChainReadiness int `json:"crypto_supply_chain_readiness"`
}

// MaturityResult is the canonical RIKKA-ARCH-01 evaluation output (schemas/maturity.schema.json).
type MaturityResult struct {
	PolicyVersion                   string                     `json:"policy_version"`
	ControlID                       string                     `json:"control_id"`
	AssetClass                      string                     `json:"asset_class"`
	AssetClassLabel                 string                     `json:"asset_class_label"`
	ComparableWithTransactional     bool                       `json:"comparable_with_transactional"`
	EngineeringMaturityScore        int                        `json:"engineering_maturity_score"`
	EngineeringMaturityLevel        string                     `json:"engineering_maturity_level"`
	EngineeringMaturityPillars      EngineeringMaturityPillars `json:"engineering_maturity_pillars"`
	AutomatedThreatResilienceScore  int                        `json:"automated_threat_resilience_score"`
	AutomatedThreatResilienceRating string                     `json:"automated_threat_resilience_rating"`
	AutomatedThreatPillars          AutomatedThreatPillars     `json:"automated_threat_pillars"`
	ProductionFitness               string                     `json:"production_fitness"`
	RemediationStrategy             string                     `json:"remediation_strategy"`
	RemediationRationale            string                     `json:"remediation_rationale"`
	AntiPatternsDetected            []string                   `json:"anti_patterns_detected"`
	PositiveControlsVerified        []string                   `json:"positive_controls_verified"`
	ComparabilityDisclaimer         *string                    `json:"comparability_disclaimer"`
}

func clampInt(val, lo, hi int) int {
	if val < lo {
		return lo
	}
	if val > hi {
		return hi
	}
	return val
}

func boolPoints(cond bool, pts int) int {
	if cond {
		return pts
	}
	return 0
}

// EvaluateMaturityProfile deterministically evaluates RIKKA-ARCH-01 4-Dimensional Fair Security Profile.
func EvaluateMaturityProfile(sig MaturitySignals) MaturityResult {
	assetLabels := map[string]string{
		"C0": "Static / Primitive Surface",
		"C1": "Simple / Single-Role Utility (ASVS L1)",
		"C2": "Standard Business Application (ASVS L2)",
		"C3": "Enterprise / Mission-Critical Core (ASVS L3)",
	}

	targetType := strings.ToLower(strings.TrimSpace(sig.TargetType))
	if targetType == "" {
		targetType = "web_app"
	}
	filesScanned := sig.FilesScanned
	if filesScanned < 0 {
		filesScanned = 0
	}
	endpointsCount := sig.EndpointsCount
	if endpointsCount < 0 {
		endpointsCount = 0
	}
	crit := sig.CriticalFindings
	if crit < 0 {
		crit = 0
	}
	high := sig.HighFindings
	if high < 0 {
		high = 0
	}
	med := sig.MediumFindings
	if med < 0 {
		med = 0
	}
	sqliFiles := sig.SystemicSqliFiles
	if sqliFiles < 0 {
		sqliFiles = 0
	}
	oneShot := sig.OneShotCompromiseVectors
	if oneShot < 0 {
		oneShot = 0
	}

	apSet := make(map[string]bool, len(sig.AntiPatterns))
	for _, raw := range sig.AntiPatterns {
		tok := strings.TrimSpace(raw)
		if len(tok) >= 2 {
			if len(tok) > 120 {
				tok = tok[:120]
			}
			apSet[tok] = true
		}
	}
	apSorted := make([]string, 0, len(apSet))
	for k := range apSet {
		apSorted = append(apSorted, k)
	}
	sort.Strings(apSorted)

	// Dimension 1: Asset Complexity Class
	assetClass := "C1"
	if targetType == "static" || targetType == "domain_dns" || (!sig.HasAuth && !sig.HasDatabase && !sig.ModernSupportedFramework && filesScanned <= 15) {
		assetClass = "C0"
	} else if (filesScanned >= 400 || endpointsCount >= 20) && sig.HasMultiRole && sig.HasExternalIntegrations {
		assetClass = "C3"
	} else if filesScanned > 150 || endpointsCount >= 12 || sig.HasMultiRole || sig.HasExternalIntegrations {
		assetClass = "C2"
	}
	comparable := assetClass != "C0"

	// Dimension 2: Security Engineering Maturity
	arch := clampInt(
		boolPoints(sig.ModernSupportedFramework, 6)+
			boolPoints(sig.OrmOrPreparedStatements, 6)+
			boolPoints(sig.StructuredValidationLayer, 5)+
			boolPoints(sig.ZeroHardcodedSecretsOrDebug, 4)+
			boolPoints(sig.OutputEscapingAndSafeSinks, 4)-
			boolPoints(apSet["framework_misuse_antipattern"], 4)-
			boolPoints(apSet["systemic_sqli_or_dangerous_sinks"], 8)-
			boolPoints(apSet["webroot_tunnel_or_webshell"], 10)-
			boolPoints(apSet["hardcoded_secrets"], 6),
		0, 25,
	)

	iam := clampInt(
		boolPoints(sig.AuthEnforcedOnProtectedRoutes, 6)+
			boolPoints(sig.SessionRotationAndCookieFlags, 5)+
			boolPoints(sig.MultiRoleRbacPolicyVerified, 7)+
			boolPoints(sig.SsoOauthPkceOrMfaPasskey, 7)-
			boolPoints(apSet["rbac_or_bfla_bypass"], 12)-
			boolPoints(apSet["weak_password_hashing"], 6)-
			boolPoints(apSet["session_fixation"], 5),
		0, 25,
	)

	defense := clampInt(
		boolPoints(sig.ActiveRateLimitingVerified, 7)+
			boolPoints(sig.CsrfProtectionVerified, 5)+
			boolPoints(sig.WafIpsOrStrictProxyTrust, 5)+
			boolPoints(sig.UploadBoundaryValidated, 4)+
			boolPoints(sig.AuditLogAndTxIntegrity, 4)-
			boolPoints(apSet["error_or_stack_trace_leak"], 5)-
			boolPoints(apSet["host_header_poisoning"], 4)-
			boolPoints(apSet["writable_upload_or_unrestricted_upload"], 7),
		0, 25,
	)

	supplyChain := clampInt(
		boolPoints(sig.SupportedRuntimeAndFramework, 8)+
			boolPoints(sig.SupportedDatabaseAndCache, 5)+
			boolPoints(sig.ManagedLockfileSbom, 6)+
			boolPoints(sig.ZeroUnpatchedKevOrCriticalCve, 6)-
			boolPoints(apSet["eol_runtime_or_framework"], 10)-
			boolPoints(apSet["eol_database"], 5)-
			boolPoints(apSet["unpatched_kev_or_critical_cve"], 10)-
			boolPoints(apSet["vendored_legacy_libs_without_pm"], 4),
		0, 25,
	)

	maturityScore := arch + iam + defense + supplyChain
	l3Blocked := apSet["eol_runtime_or_framework"] ||
		apSet["rbac_or_bfla_bypass"] ||
		apSet["webroot_tunnel_or_webshell"] ||
		apSet["systemic_sqli_or_dangerous_sinks"]

	maturityLevel := "L0"
	if maturityScore >= 80 && !l3Blocked {
		maturityLevel = "L3"
	} else if maturityScore >= 60 {
		maturityLevel = "L2"
	} else if maturityScore >= 35 {
		maturityLevel = "L1"
	}

	// Dimension 3: Automated-Threat Resilience
	zeroOneShot := 0
	if oneShot == 0 && !apSet["webroot_tunnel_or_webshell"] && !apSet["unpatched_kev_or_critical_cve"] {
		zeroOneShot = 25
	}

	antiAuto := clampInt(
		boolPoints(sig.ActiveRateLimitingVerified, 10)+
			boolPoints(sig.WafIpsOrStrictProxyTrust, 8)+
			boolPoints(!apSet["error_or_stack_trace_leak"], 7),
		0, 25,
	)

	var blastRadius int
	if assetClass == "C0" {
		blastRadius = clampInt(
			boolPoints(sig.StressStableUnderLoad, 8)+
				boolPoints(sig.CacheControlNoStoreVerified, 5),
			0, 25,
		)
	} else {
		blastRadius = clampInt(
			boolPoints(sig.AuthEnforcedOnProtectedRoutes && !apSet["rbac_or_bfla_bypass"], 8)+
				boolPoints(sig.SessionRotationAndCookieFlags && !apSet["session_fixation"], 6)+
				boolPoints(sig.CacheControlNoStoreVerified, 5)+
				boolPoints(sig.StressStableUnderLoad, 6),
			0, 25,
		)
	}

	cryptoSc := clampInt(
		boolPoints(sig.TlsAndDnsHardened, 8)+
			boolPoints(sig.SupportedRuntimeAndFramework && !apSet["eol_runtime_or_framework"], 7)+
			boolPoints(sig.SupportedDatabaseAndCache && !apSet["eol_database"], 5)+
			boolPoints(sig.ZeroUnpatchedKevOrCriticalCve && !apSet["unpatched_kev_or_critical_cve"], 5),
		0, 25,
	)

	autoScore := zeroOneShot + antiAuto + blastRadius + cryptoSc
	autoRating := "vulnerable"
	if zeroOneShot == 0 || autoScore < 35 {
		autoRating = "critical_exposure"
	} else if autoScore >= 80 {
		autoRating = "resilient"
	} else if autoScore >= 60 {
		autoRating = "defended"
	}

	// Dimension 4: Objective Production Fitness & Remediation Strategy
	hasBankruptcy := (apSet["eol_runtime_or_framework"] && (sqliFiles >= 10 || crit >= 3 || apSet["webroot_tunnel_or_webshell"])) ||
		(sqliFiles >= 25 && !sig.ModernSupportedFramework)

	var strategy, rationale string
	if hasBankruptcy {
		strategy = "rebuild_or_decommission"
		rationale = fmt.Sprintf(
			"Systemic architectural bankruptcy detected (%d vulnerable SQLi files, %d critical findings, EOL/unsupported core stack). Incremental patching is uneconomical; plan controlled decommission or ground-up rebuild on a supported stack.",
			sqliFiles, crit,
		)
	} else if crit > 0 || oneShot > 0 || apSet["rbac_or_bfla_bypass"] || sqliFiles >= 3 ||
		((assetClass == "C2" || assetClass == "C3") && (maturityLevel == "L0" || maturityLevel == "L1")) {
		strategy = "refactor_and_harden"
		rationale = fmt.Sprintf(
			"Structural security gaps detected in %s asset (Maturity %s %d/100, %d critical findings, %d one-shot vectors). Refactor authentication, query binding, and framework guards before production exposure.",
			assetClass, maturityLevel, maturityScore, crit, oneShot,
		)
	} else if high > 0 || med > 0 || len(apSorted) > 0 {
		strategy = "patch_and_harden"
		rationale = fmt.Sprintf(
			"Core architecture is viable for %s (%s %d/100), but %d high, %d medium findings, and %d anti-patterns require targeted configuration hardening and dependency remediation.",
			assetClass, maturityLevel, maturityScore, high, med, len(apSorted),
		)
	} else {
		strategy = "maintain_and_monitor"
		rationale = fmt.Sprintf(
			"Zero unresolved critical/high/medium findings or anti-patterns in %s asset (Maturity %s %d/100, Automated-Threat %d/100). Maintain continuous monitoring, dependency updates, and periodic re-verification.",
			assetClass, maturityLevel, maturityScore, autoScore,
		)
	}

	fitness := "basic_operational"
	if assetClass == "C0" && crit == 0 && high == 0 && len(apSorted) == 0 {
		fitness = "static_non_transactional"
	} else if maturityLevel == "L0" || crit > 0 || oneShot > 0 || hasBankruptcy {
		fitness = "non_production_prototype"
	} else if maturityLevel == "L3" && high == 0 && (autoRating == "resilient" || autoRating == "defended") {
		fitness = "enterprise_critical_ready"
	} else if (maturityLevel == "L2" || maturityLevel == "L3") && high == 0 {
		fitness = "corporate_production"
	}

	var disclaimer *string
	if assetClass == "C0" {
		d := "Asset Class C0 (Static / Primitive Surface): contains no verified authentication, session state, or transactional database layer. Do NOT compare its Vulnerability Hygiene grade directly against dynamic transactional applications (C1-C3)."
		disclaimer = &d
	} else if assetClass == "C1" {
		d := "Asset Class C1 (Simple / Single-Role Utility): smaller attack surface and lower architectural complexity than C2/C3 enterprise applications. Compare scores alongside Engineering Maturity and Asset Complexity Class."
		disclaimer = &d
	}

	posMap := []struct {
		key string
		val bool
	}{
		{"modern_supported_framework", sig.ModernSupportedFramework},
		{"orm_or_prepared_statements", sig.OrmOrPreparedStatements},
		{"structured_validation_layer", sig.StructuredValidationLayer},
		{"zero_hardcoded_secrets_or_debug", sig.ZeroHardcodedSecretsOrDebug},
		{"output_escaping_and_safe_sinks", sig.OutputEscapingAndSafeSinks},
		{"auth_enforced_on_protected_routes", sig.AuthEnforcedOnProtectedRoutes},
		{"session_rotation_and_cookie_flags", sig.SessionRotationAndCookieFlags},
		{"multi_role_rbac_policy_verified", sig.MultiRoleRbacPolicyVerified},
		{"sso_oauth_pkce_or_mfa_passkey", sig.SsoOauthPkceOrMfaPasskey},
		{"active_rate_limiting_verified", sig.ActiveRateLimitingVerified},
		{"csrf_protection_verified", sig.CsrfProtectionVerified},
		{"waf_ips_or_strict_proxy_trust", sig.WafIpsOrStrictProxyTrust},
		{"upload_boundary_validated", sig.UploadBoundaryValidated},
		{"audit_log_and_tx_integrity", sig.AuditLogAndTxIntegrity},
		{"supported_runtime_and_framework", sig.SupportedRuntimeAndFramework},
		{"supported_database_and_cache", sig.SupportedDatabaseAndCache},
		{"managed_lockfile_sbom", sig.ManagedLockfileSbom},
		{"zero_unpatched_kev_or_critical_cve", sig.ZeroUnpatchedKevOrCriticalCve},
	}
	positiveControls := make([]string, 0, len(posMap))
	for _, p := range posMap {
		if p.val {
			positiveControls = append(positiveControls, p.key)
		}
	}
	sort.Strings(positiveControls)

	return MaturityResult{
		PolicyVersion:               PolicyVersion,
		ControlID:                   "RIKKA-ARCH-01",
		AssetClass:                  assetClass,
		AssetClassLabel:             assetLabels[assetClass],
		ComparableWithTransactional: comparable,
		EngineeringMaturityScore:    maturityScore,
		EngineeringMaturityLevel:    maturityLevel,
		EngineeringMaturityPillars: EngineeringMaturityPillars{
			ArchitectureCodeHygiene:   arch,
			IdentityAccessEngineering: iam,
			ActiveDefenseIntegrity:    defense,
			SupplyChainLifecycle:      supplyChain,
		},
		AutomatedThreatResilienceScore:  autoScore,
		AutomatedThreatResilienceRating: autoRating,
		AutomatedThreatPillars: AutomatedThreatPillars{
			ZeroOneShotExposure:        zeroOneShot,
			AntiAutomationControls:     antiAuto,
			BlastRadiusContainment:     blastRadius,
			CryptoSupplyChainReadiness: cryptoSc,
		},
		ProductionFitness:        fitness,
		RemediationStrategy:      strategy,
		RemediationRationale:     rationale,
		AntiPatternsDetected:     apSorted,
		PositiveControlsVerified: positiveControls,
		ComparabilityDisclaimer:  disclaimer,
	}
}
