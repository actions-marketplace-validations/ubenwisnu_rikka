<?php

declare(strict_types=1);

namespace Rikka\Examples;

use InvalidArgumentException;
use JsonException;
use RuntimeException;

/**
 * Reference Deterministic Host Guard, 6-Layer Brain Loader, Posture Engine, Scope Gate, 4D Maturity Evaluator & Secure HTTP Transport for Rikka (v1.5.1).
 *
 * Enforces deterministic host-side security boundaries:
 *  - Agent allowlists & symlink-safe canonical path containment
 *  - HTTP method, port allowlist, host allowlist, full non-global IP/IPv6/mapped-IPv4/obfuscated-IP
 *    SSRF protection, optional DNS A/AAAA resolution pinning, and redirect-disabled policy
 *  - 3-pass URL-decoded, camelCase & concatenated mutating-token path guard
 *  - Pre-JSON structural secret redaction, UTF-8-safe valid-JSON payload byte caps, and optional
 *    per-session random delimiter nonces (MITRE ATLAS AML.T0051)
 *  - Deterministic 6-domain security posture scoring with Hard-Caps (standards/posture-scoring.json)
 */
final class RikkaGuard
{
    public const POLICY_VERSION = '1.5.1';

    /**
     * @var list<string>
     */
    private const ALLOWED_AGENTS = ['stress', 'va', 'pentest', 'analyst'];

    /**
     * @var list<string>
     */
    private const ALLOWED_METHODS = ['GET', 'HEAD', 'OPTIONS'];

    /**
     * @var array<string, int>
     */
    private const DOMAIN_WEIGHTS = [
        'transport_crypto' => 20,
        'http_headers_cookies' => 15,
        'authentication_access' => 20,
        'exposure_supply_chain' => 20,
        'perimeter_waf_input' => 15,
        'capacity_resilience' => 10,
    ];

    /**
     * @var array<string, string>
     */
    private const LAYERS = [
        'souls' => 'SOUL.md',
        'rules' => 'RULES.md',
        'skills' => 'SKILL.md',
        'styles' => 'STYLE.md',
        'workflows' => 'WORKFLOW.md',
        'memorys' => 'MEMORY.md',
    ];

    /**
     * @var list<string>
     */
    public const DEFAULT_MUTATING_TOKENS = [
        'artisan', 'cancel', 'clear', 'cmd', 'deactivate', 'delete', 'destroy',
        'disable', 'drop', 'eval', 'exec', 'execute', 'flush', 'format',
        'install', 'kill', 'logoff', 'logout', 'migrate', 'purge', 'reboot',
        'remove', 'reset', 'restart', 'revoke', 'seed', 'shell', 'shutdown',
        'signoff', 'signout', 'stop', 'truncate', 'uninstall', 'unsubscribe', 'wipe',
    ];

    /**
     * @var list<string>
     */
    public const DEFAULT_CONCATENATED_SUBSTRINGS = [
        'deactivate', 'delete', 'destroy', 'logoff', 'logout', 'purge', 'reboot',
        'revoke', 'shutdown', 'signoff', 'signout', 'truncate', 'uninstall', 'unsubscribe',
    ];

    private const HEADER_NAME_REGEX = '/^[A-Za-z0-9!#$%&\'*+\-.^_`|~]+$/';

    /** @var list<string> */
    private const SAFE_AUDIT_META_KEYS = [
        'cookie_flags', 'cookies_flags', 'session_id_rotated', 'session_rotated',
        'csrf_token_present', 'xsrf_token_present', 'token_count', 'max_tokens',
        'prompt_tokens', 'completion_tokens', 'total_tokens', 'input_tokens',
        'output_tokens', 'session_timeout', 'session_ttl', 'session_lifetime',
        'password_policy', 'password_min_length', 'key_size', 'key_bits',
        'public_key', 'public_key_alg', 'api_key_required', 'token_type',
        'auth_type', 'cookie_count',
    ];

    /** @var list<string> */
    private const SAFE_META_SUFFIXES = [
        '_present', '_rotated', '_enabled', '_required', '_valid', '_verified',
        '_configured', '_enforced', '_count', '_length', '_policy', '_flags',
        '_ttl', '_timeout', '_lifetime', '_alg', '_algorithm', '_type',
        '_size', '_bits', '_header_name',
    ];

    /** @var list<string> */
    private const SAFE_BOOL_PREFIXES = [
        'has_', 'is_', 'require_', 'requires_', 'use_', 'uses_', 'allow_', 'supports_',
    ];

    /** @var list<string> */
    private const SENSITIVE_EXACT_KEYS = [
        'token', 'tokens', 'cookie', 'cookies', 'session', 'sessions',
        'authorization', 'proxy_authorization', 'set_cookie', 'dsn',
        'connection_string', 'credential', 'credentials', 'secret', 'secrets',
        'password', 'passwd', 'passphrase', 'pwd', 'apikey', 'api_key',
        'access_key', 'private_key', 'client_secret', 'app_key', 'session_id',
        'auth_header', 'bearer',
    ];

    /** @var list<string> */
    private const SENSITIVE_LAST_TOKENS = [
        'password', 'passwd', 'passphrase', 'pwd', 'secret', 'secrets',
        'token', 'tokens', 'credential', 'credentials', 'cookie', 'cookies',
        'dsn', 'authorization', 'apikey', 'passcode', 'pin',
    ];

    /** @var list<string> */
    private const SENSITIVE_LAST_PAIRS = [
        'api_key', 'access_key', 'private_key', 'app_key', 'signing_key',
        'encryption_key', 'master_key', 'secret_key', 'auth_key', 'session_id',
        'connection_string', 'set_cookie', 'proxy_authorization',
    ];

    private static function normalizeKeySnake(string $key): string
    {
        $s = (string) preg_replace('/([a-z0-9])([A-Z])/', '$1_$2', trim($key));
        $s = (string) preg_replace('/([A-Z]+)([A-Z][a-z])/', '$1_$2', $s);

        return strtolower(trim((string) preg_replace('/[^a-zA-Z0-9]+/', '_', $s), '_'));
    }

    /**
     * Detect camelCase/snake_case/kebab-case sensitive credential keys while preserving safe audit metadata.
     */
    public static function isSensitiveKey(string $key): bool
    {
        $norm = self::normalizeKeySnake($key);
        if ($norm === '' || in_array($norm, self::SAFE_AUDIT_META_KEYS, true)) {
            return false;
        }
        foreach (self::SAFE_META_SUFFIXES as $sfx) {
            if (str_ends_with($norm, $sfx)) {
                return false;
            }
        }
        if (in_array($norm, self::SENSITIVE_EXACT_KEYS, true)) {
            return true;
        }
        $parts = array_values(array_filter(explode('_', $norm), static fn (string $p): bool => $p !== ''));
        $n = count($parts);
        if ($n === 0) {
            return false;
        }
        if (in_array($parts[$n - 1], self::SENSITIVE_LAST_TOKENS, true)) {
            return true;
        }

        return $n >= 2 && in_array($parts[$n - 2].'_'.$parts[$n - 1], self::SENSITIVE_LAST_PAIRS, true);
    }

    private static function shouldRedactSensitiveEntry(string $key, mixed $value): bool
    {
        if ($value === null || ! self::isSensitiveKey($key)) {
            return false;
        }
        if (is_bool($value)) {
            $norm = self::normalizeKeySnake($key);
            foreach (self::SAFE_BOOL_PREFIXES as $pfx) {
                if (str_starts_with($norm, $pfx)) {
                    return false;
                }
            }
        }

        return true;
    }

    /**
     * Validate custom HTTP headers fail-closed against RFC 7230 and CRLF/NUL injection (RK-N04).
     *
     * @param  array<mixed, mixed>  $headers
     * @return list<string>|null
     */
    public static function validateRequestHeaders(array $headers): ?array
    {
        $out = [];
        foreach ($headers as $hk => $hv) {
            if (! is_string($hk) || ! is_string($hv)) {
                return null;
            }
            if (preg_match(self::HEADER_NAME_REGEX, $hk) !== 1 || preg_match('/[\r\n\x00]/', $hv) === 1) {
                return null;
            }
            if (strtolower($hk) !== 'host') {
                $out[] = "{$hk}: {$hv}";
            }
        }

        return $out;
    }

    /**
     * Fail-closed, symlink-safe 6-layer system prompt assembler.
     */
    public static function assembleSystemPrompt(
        string $projectRoot,
        string $agent,
        string $namespace = 'rikka'
    ): string {
        if (! in_array($agent, self::ALLOWED_AGENTS, true)) {
            throw new InvalidArgumentException("Unsupported Rikka agent key: {$agent}");
        }

        if (preg_match('/^[a-zA-Z0-9_-]+$/', $namespace) !== 1) {
            throw new InvalidArgumentException("Invalid Rikka namespace: {$namespace}");
        }

        if (is_link($projectRoot)) {
            throw new RuntimeException("Refusing symlinked projectRoot: {$projectRoot}");
        }

        $realRoot = realpath($projectRoot);
        if ($realRoot === false || ! is_dir($realRoot)) {
            throw new RuntimeException("Project root directory does not exist: {$projectRoot}");
        }

        $sections = [];

        foreach (self::LAYERS as $folder => $filename) {
            $resolved = self::resolveContainedFile($realRoot, [
                "{$realRoot}/.agents/{$folder}/{$namespace}/{$agent}/{$filename}",
                "{$realRoot}/{$folder}/{$agent}/{$filename}",
            ]);
            if ($resolved === null) {
                throw new RuntimeException("Missing required Rikka cognitive layer [{$folder}/{$agent}/{$filename}].");
            }

            $content = self::stripFrontmatter((string) file_get_contents($resolved));
            if ($content === '') {
                throw new RuntimeException("Empty Rikka cognitive layer [{$resolved}].");
            }

            $sections[] = $content;
        }

        $taxonomyPath = self::resolveContainedFile($realRoot, [
            "{$realRoot}/.agents/memorys/{$namespace}/attack-taxonomy/MEMORY.md",
            "{$realRoot}/memorys/attack-taxonomy/MEMORY.md",
        ]);

        if ($taxonomyPath === null) {
            throw new RuntimeException('Missing required Rikka shared attack-taxonomy/MEMORY.md.');
        }

        $sections[] = self::stripFrontmatter((string) file_get_contents($taxonomyPath));

        return implode("\n\n---\n\n", $sections);
    }

    /**
     * Deterministic read-only GET path validator.
     *
     * @param  list<string>|null  $allowedPrefixes
     */
    public static function sanitizeReadOnlyPath(string $rawPath, ?array $allowedPrefixes = null): ?string
    {
        $candidate = trim($rawPath);
        if ($candidate === '' || strlen($candidate) > 160 || preg_match('/[\x00-\x1F\x7F]/', $candidate) === 1) {
            return null;
        }

        $decoded = $candidate;
        for ($i = 0; $i < 3; $i++) {
            $next = rawurldecode($decoded);
            if (preg_match('/[\x00-\x1F\x7F]/', $next) === 1) {
                return null;
            }
            if ($next === $decoded) {
                break;
            }
            $decoded = $next;
        }

        if (
            str_contains($decoded, '%')
            || str_contains($decoded, '://')
            || str_contains($decoded, '\\')
            || str_contains($decoded, '?')
            || str_contains($decoded, '#')
            || str_starts_with($decoded, '//')
            || str_contains($decoded, '//')
        ) {
            return null;
        }

        if (! str_starts_with($decoded, '/')) {
            $decoded = '/'.$decoded;
        }

        if (preg_match('/^\/[a-zA-Z0-9._\-~\/]+$/', $decoded) !== 1) {
            return null;
        }

        [$mutatingTokens, $concatSubstrings] = self::loadMutatingRules();

        foreach (explode('/', trim($decoded, '/')) as $segment) {
            if ($segment === '.' || $segment === '..') {
                return null;
            }

            $camelSplit = preg_replace(['/([a-z0-9])([A-Z])/', '/([A-Z]+)([A-Z][a-z])/'], '$1 $2', $segment) ?? $segment;
            $tokens = preg_split('/[._\-\s]+/', strtolower($camelSplit)) ?: [];
            foreach ($tokens as $token) {
                if ($token !== '' && in_array($token, $mutatingTokens, true)) {
                    return null;
                }
            }

            $compact = strtolower((string) preg_replace('/[^a-zA-Z0-9]/', '', $segment));
            foreach ($concatSubstrings as $sub) {
                if (str_contains($compact, $sub)) {
                    return null;
                }
            }
        }

        if ($allowedPrefixes !== null) {
            $matched = false;
            foreach ($allowedPrefixes as $prefix) {
                $base = rtrim((string) $prefix, '/');
                if ((string) $prefix !== '' && ($base === '' || $decoded === $base || str_starts_with($decoded, $base.'/'))) {
                    $matched = true;
                    break;
                }
            }
            if (! $matched) {
                return null;
            }
        }

        return $decoded;
    }

    /**
     * Request-level deterministic policy guard enforcing method, scheme, host allowlist,
     * port allowlist, comprehensive non-global IPv4/IPv6/mapped-IPv4/obfuscated-IP blocking,
     * optional DNS A/AAAA pre-resolution pinning (anti-DNS-rebinding), and follow_redirects=false.
     *
     * @param  list<string>  $allowedHosts
     * @param  list<int>  $allowedPorts
     * @return array{method: string, url: string, host: string, port: int, path: string, follow_redirects: false, pinned_ips: list<string>}|null
     */
    public static function validateReadOnlyRequest(
        string $method,
        string $url,
        array $allowedHosts,
        bool $allowPrivateTargets = false,
        array $allowedPorts = [80, 443],
        bool $resolveDns = false,
        ?callable $resolver = null
    ): ?array {
        $upperMethod = strtoupper(trim($method));
        if (! in_array($upperMethod, self::ALLOWED_METHODS, true)) {
            return null;
        }

        $normalizedAllowlist = array_values(array_filter(array_map(
            static fn (string $h): string => strtolower(trim($h, " \t\n\r\0\x0B[]")),
            $allowedHosts
        )));
        if ($normalizedAllowlist === [] || $allowedPorts === []) {
            return null;
        }

        $parts = parse_url(trim($url));
        if (! is_array($parts)) {
            return null;
        }

        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        if (! in_array($scheme, ['http', 'https'], true)) {
            return null;
        }

        if (isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment'])) {
            return null;
        }

        $rawHost = strtolower(trim((string) ($parts['host'] ?? ''), '[]'));
        if ($rawHost === '' || ! in_array($rawHost, $normalizedAllowlist, true)) {
            return null;
        }

        $port = isset($parts['port']) ? (int) $parts['port'] : ($scheme === 'https' ? 443 : 80);
        if (! in_array($port, $allowedPorts, true)) {
            return null;
        }

        if (! $allowPrivateTargets && self::isDisallowedTargetHost($rawHost)) {
            return null;
        }

        $pinnedIps = [];
        if ($resolveDns) {
            if ($resolver !== null) {
                $resolvedList = $resolver($rawHost, $port);
                if (! is_array($resolvedList) || $resolvedList === []) {
                    return null;
                }
                foreach ($resolvedList as $rawIp) {
                    $ip = explode('%', (string) $rawIp, 2)[0];
                    if ($ip === '' || (! $allowPrivateTargets && self::isNonGlobalIp($ip))) {
                        return null;
                    }
                    $pinnedIps[] = $ip;
                }
                $pinnedIps = array_values(array_unique($pinnedIps));
            } elseif (filter_var($rawHost, FILTER_VALIDATE_IP) !== false) {
                $pinnedIps = [$rawHost];
            } else {
                $records = @dns_get_record($rawHost, DNS_A | DNS_AAAA);
                if (! is_array($records) || $records === []) {
                    return null;
                }
                foreach ($records as $rec) {
                    $ip = (string) ($rec['ip'] ?? $rec['ipv6'] ?? '');
                    if ($ip === '') {
                        continue;
                    }
                    if (! $allowPrivateTargets && self::isNonGlobalIp($ip)) {
                        return null;
                    }
                    $pinnedIps[] = $ip;
                }
                $pinnedIps = array_values(array_unique($pinnedIps));
                if ($pinnedIps === []) {
                    return null;
                }
            }
        }

        $rawPath = (string) ($parts['path'] ?? '/');
        $safePath = ($rawPath === '' || $rawPath === '/') ? '/' : self::sanitizeReadOnlyPath($rawPath);
        if ($safePath === null) {
            return null;
        }

        $defaultPort = ($scheme === 'https') ? 443 : 80;
        $portSuffix = ($port !== $defaultPort) ? ":{$port}" : '';
        $hostFormatted = str_contains($rawHost, ':') ? "[{$rawHost}]" : $rawHost;

        return [
            'method' => $upperMethod,
            'url' => "{$scheme}://{$hostFormatted}{$portSuffix}{$safePath}",
            'host' => $rawHost,
            'port' => $port,
            'path' => $safePath,
            'follow_redirects' => false,
            'pinned_ips' => $pinnedIps,
        ];
    }

    /**
     * Deterministically redacts common credential, token, DSN, and private-key patterns in strings.
     */
    public static function redactSecrets(string $text): string
    {
        if ($text === '') {
            return '';
        }

        $patterns = [
            '/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/i' => '[REDACTED_PRIVATE_KEY]',
            '/\b(Bearer|Basic)\s+[A-Za-z0-9+\/_=.\-]{12,}/i' => '$1 [REDACTED]',
            '/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/' => '[REDACTED_JWT]',
            '/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/' => '[REDACTED_AWS_KEY]',
            '/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/' => '[REDACTED_GITHUB_TOKEN]',
            '/\bgithub_pat_[A-Za-z0-9_]{20,}\b/' => '[REDACTED_GITHUB_TOKEN]',
            '/\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,}\b/' => '[REDACTED_API_KEY]',
            '/\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/' => '[REDACTED_STRIPE_KEY]',
            '/\bAIza[0-9A-Za-z_\-]{35}\b/' => '[REDACTED_GOOGLE_KEY]',
            '/\bxox[baprs]-[A-Za-z0-9\-]{12,}\b/' => '[REDACTED_SLACK_TOKEN]',
            '/([a-zA-Z][a-zA-Z0-9+.\-]*:\/\/[^\/\s:@]+:)([^\/\s@]+)(@)/' => '$1[REDACTED]$3',
            '/((?:["\']?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|app[_-]?key|db[_-]?password|cookie|set-cookie)["\']?)\s*[:=]\s*["\']?)([^\s"\',;}{)\]]{3,})(["\']?)/i' => '$1[REDACTED]$3',
        ];

        $redacted = $text;
        foreach ($patterns as $regex => $replacement) {
            $redacted = preg_replace($regex, $replacement, $redacted) ?? $redacted;
        }

        return $redacted;
    }

    /**
     * Recursively redacts sensitive keys, strips AML.T0051 beacons/escape tags, and enforces depth/count/length caps.
     */
    public static function sanitizeStructure(
        mixed $value,
        int $maxFieldLength = 4096,
        int $maxDepth = 12,
        int $depth = 0,
        int $maxArrayItems = 50,
        int $maxObjectKeys = 60
    ): mixed {
        if ($depth > $maxDepth) {
            return '[TRUNCATED_MAX_DEPTH]';
        }

        if (is_array($value)) {
            if (array_is_list($value)) {
                $sliced = array_slice($value, 0, $maxArrayItems);
                $out = array_map(
                    static fn (mixed $item): mixed => self::sanitizeStructure($item, $maxFieldLength, $maxDepth, $depth + 1, $maxArrayItems, $maxObjectKeys),
                    $sliced
                );
                if (count($value) > $maxArrayItems) {
                    $out[] = '...[TRUNCATED_ARRAY_ITEMS]';
                }

                return $out;
            }

            $out = [];
            $count = 0;
            foreach ($value as $k => $v) {
                if ($count >= $maxObjectKeys) {
                    $out['_truncated_keys'] = true;
                    break;
                }
                $count++;
                if (is_string($k) && self::shouldRedactSensitiveEntry($k, $v)) {
                    $out[$k] = '[REDACTED]';
                } else {
                    $cleanKey = is_string($k) ? self::sanitizeTextScalar($k, 256) : $k;
                    $out[$cleanKey] = self::sanitizeStructure($v, $maxFieldLength, $maxDepth, $depth + 1, $maxArrayItems, $maxObjectKeys);
                }
            }

            return $out;
        }

        if (is_object($value)) {
            if ($value instanceof \JsonSerializable) {
                return self::sanitizeStructure($value->jsonSerialize(), $maxFieldLength, $maxDepth, $depth + 1, $maxArrayItems, $maxObjectKeys);
            }
            if ($value instanceof \Closure) {
                return '[UNSUPPORTED_TYPE]';
            }

            return self::sanitizeStructure(get_object_vars($value), $maxFieldLength, $maxDepth, $depth + 1, $maxArrayItems, $maxObjectKeys);
        }

        if (is_resource($value)) {
            return '[UNSUPPORTED_TYPE]';
        }

        if (is_string($value)) {
            return self::sanitizeTextScalar($value, $maxFieldLength);
        }

        return $value;
    }

    /**
     * Redacts secrets structurally, neutralizes AML.T0051 escape/exfiltration beacons, guarantees valid UTF-8 JSON
     * even when maxPayloadBytes truncation triggers (RK-029), and supports optional per-session delimiter nonces (CL-04).
     *
     * @param  array<string, mixed>  $telemetry
     *
     * @throws JsonException
     */
    public static function wrapUntrustedTelemetry(
        array $telemetry,
        int $maxPayloadBytes = 65536,
        int $maxFieldLength = 4096,
        ?string $sessionNonce = null
    ): string {
        $tagName = 'untrusted_target_telemetry';
        if ($sessionNonce !== null) {
            if (preg_match('/^[a-zA-Z0-9_-]{4,64}$/', $sessionNonce) !== 1) {
                throw new InvalidArgumentException('Invalid sessionNonce format.');
            }
            $tagName .= '_'.$sessionNonce;
        }

        $sanitized = self::sanitizeStructure($telemetry, $maxFieldLength);
        $flags = JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT;
        $json = json_encode($sanitized, $flags);
        $origBytes = strlen($json);

        if ($origBytes > $maxPayloadBytes) {
            $compactFlags = JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE;
            $compact = json_encode($sanitized, $compactFlags);
            if (strlen($compact) <= $maxPayloadBytes) {
                $json = $compact;
            } else {
                $budget = max(16, $maxPayloadBytes - 140);
                while (true) {
                    $preview = mb_strcut($compact, 0, $budget, 'UTF-8');
                    $candidate = json_encode([
                        '_truncated' => true,
                        'original_bytes' => $origBytes,
                        'max_payload_bytes' => $maxPayloadBytes,
                        'preview' => $preview,
                    ], $compactFlags);
                    $candLen = strlen($candidate);
                    if ($candLen <= $maxPayloadBytes || $budget <= 0) {
                        $json = $candidate;
                        break;
                    }
                    $overshoot = $candLen - $maxPayloadBytes;
                    $budget = max(0, $budget - max(16, $overshoot));
                }
            }
        }

        return "<{$tagName}>\n{$json}\n</{$tagName}>";
    }

    /**
     * Derive Hard-Cap flags deterministically from verified findings (never from LLM-provided booleans).
     *
     * @param  list<array{severity?: string, confidence?: string, verified?: bool, kev?: bool, tags?: list<string>}>  $findings
     * @return array<string, bool>
     */
    public static function derivePostureFlags(array $findings): array
    {
        $flags = [
            'unpatched_kev_high_confidence' => false,
            'verified_critical_high_confidence' => false,
            'public_oob_mgmt_or_db' => false,
            'verified_high_high_confidence' => false,
            'client_secret_or_writable_upload' => false,
        ];
        $verifiedMedium = 0;
        foreach ($findings as $f) {
            if (($f['verified'] ?? false) !== true) {
                continue;
            }
            $severity = strtolower((string) ($f['severity'] ?? ''));
            $highConf = strtolower((string) ($f['confidence'] ?? '')) === 'high';
            $tags = array_map('strval', (array) ($f['tags'] ?? []));
            if ($highConf && (($f['kev'] ?? false) === true || in_array('unpatched_kev', $tags, true))) {
                $flags['unpatched_kev_high_confidence'] = true;
            }
            if ($highConf && ($severity === 'critical' || in_array('exposed_sensitive_artifact', $tags, true))) {
                $flags['verified_critical_high_confidence'] = true;
            }
            if (array_intersect($tags, ['public_oob_mgmt', 'public_database']) !== []) {
                $flags['public_oob_mgmt_or_db'] = true;
            }
            if ($highConf && $severity === 'high') {
                $flags['verified_high_high_confidence'] = true;
            }
            if (array_intersect($tags, ['client_bundle_secret', 'writable_upload']) !== []) {
                $flags['client_secret_or_writable_upload'] = true;
            }
            if ($severity === 'medium') {
                $verifiedMedium++;
            }
        }
        if ($verifiedMedium >= 2) {
            $flags['client_secret_or_writable_upload'] = true;
        }

        return $flags;
    }

    /**
     * Evidence-based posture score. Domains without pass/fail evidence are "unassessed", never full credit.
     * `not_applicable` leaves the denominator; `not_tested` stays in it with zero credit.
     * `null` for capacity_resilience means out of scope.
     *
     * @param  array<string, list<string>|null>  $domainChecks
     * @param  array<string, bool>  $flags
     * @param  list<array<string, mixed>>  $findings
     * @return array{
     *   policy_version: string,
     *   overall_score: float|null,
     *   grade: string,
     *   coverage: float,
     *   domains: array<string, float|null>,
     *   unassessed_domains: list<string>,
     *   out_of_scope_domains: list<string>,
     *   triggered_hard_caps: list<array{cap_id: string, max_score: int, reason: string}>
     * }
     */
    public static function calculatePostureScore(
        array $domainChecks,
        bool $rootReachable = true,
        array $flags = [],
        array $findings = []
    ): array {
        $active = self::derivePostureFlags($findings);
        foreach ($flags as $key => $value) {
            $active[$key] = ! empty($active[$key]) || (bool) $value;
        }

        $domainsOut = [];
        $unassessed = [];
        $outOfScope = [];
        $earned = 0.0;
        $activeMax = 0;
        $assessedMax = 0;

        foreach (self::DOMAIN_WEIGHTS as $domainId => $maxPts) {
            if ($domainId === 'capacity_resilience' && array_key_exists($domainId, $domainChecks) && $domainChecks[$domainId] === null) {
                $domainsOut[$domainId] = null;
                $outOfScope[] = $domainId;

                continue;
            }

            $activeMax += $maxPts;

            if ($domainId === 'http_headers_cookies' && ! $rootReachable) {
                $domainsOut[$domainId] = 0.0;
                $assessedMax += $maxPts;

                continue;
            }

            $checks = array_values((array) ($domainChecks[$domainId] ?? []));
            $inScope = array_values(array_filter($checks, static fn (string $st): bool => $st !== 'not_applicable'));
            $hasEvidence = array_filter($inScope, static fn (string $st): bool => $st === 'pass' || $st === 'fail') !== [];

            if (! $hasEvidence) {
                if (! $rootReachable) {
                    $domainsOut[$domainId] = 0.0;
                    $assessedMax += $maxPts;
                } else {
                    $domainsOut[$domainId] = null;
                    $unassessed[] = $domainId;
                }

                continue;
            }

            $passed = count(array_filter($inScope, static fn (string $st): bool => $st === 'pass'));
            $score = round(($passed / count($inScope)) * $maxPts, 1);
            $domainsOut[$domainId] = $score;
            $earned += $score;
            $assessedMax += $maxPts;
        }

        $coverage = $activeMax > 0 ? $assessedMax / $activeMax : 0.0;
        $overall = $assessedMax > 0 ? round(($earned / $assessedMax) * 100.0, 1) : null;

        $hardCaps = [];
        if (! empty($active['unpatched_kev_high_confidence']) || ! empty($active['verified_critical_high_confidence'])) {
            $hardCaps[] = [
                'cap_id' => 'HC-KEV-OR-CRITICAL',
                'max_score' => 49,
                'reason' => 'Confirmed unpatched CISA KEV or verified Critical exposure (Confidence: High).',
            ];
        }
        if (! empty($active['public_oob_mgmt_or_db']) || ! empty($active['verified_high_high_confidence'])) {
            $hardCaps[] = [
                'cap_id' => 'HC-OOB-MGMT-OR-HIGH',
                'max_score' => 64,
                'reason' => 'Public out-of-band management/database exposure or verified High finding.',
            ];
        }
        if (! empty($active['client_secret_or_writable_upload'])) {
            $hardCaps[] = [
                'cap_id' => 'HC-VENDOR-NEGLIGENCE',
                'max_score' => 77,
                'reason' => 'Verified client-bundle secret leak, writable upload path, or multiple Medium findings.',
            ];
        }
        $evidenceCapTriggered = $hardCaps !== [];
        if ($overall !== null && $coverage < 0.9) {
            $hardCaps[] = [
                'cap_id' => 'HC-INSUFFICIENT-COVERAGE',
                'max_score' => 94,
                'reason' => 'Less than 90% of in-scope domain weight has pass/fail evidence; A+ is unavailable.',
            ];
        }

        if ($overall !== null) {
            foreach ($hardCaps as $cap) {
                if ($overall > (float) $cap['max_score']) {
                    $overall = (float) $cap['max_score'];
                }
            }
        }

        $grade = ($overall === null || ($coverage < 0.5 && ! $evidenceCapTriggered))
            ? 'UNASSESSED'
            : self::scoreToGrade($overall);

        return [
            'policy_version' => self::POLICY_VERSION,
            'overall_score' => $overall,
            'grade' => $grade,
            'coverage' => round($coverage, 3),
            'domains' => $domainsOut,
            'unassessed_domains' => $unassessed,
            'out_of_scope_domains' => $outOfScope,
            'triggered_hard_caps' => $hardCaps,
        ];
    }

    private static function scoreToGrade(float $score): string
    {
        if ($score >= 95.0) {
            return 'A+';
        }
        if ($score >= 88.0) {
            return 'A';
        }
        if ($score >= 78.0) {
            return 'B';
        }
        if ($score >= 65.0) {
            return 'C';
        }
        if ($score >= 50.0) {
            return 'D';
        }

        return 'F';
    }

    private static function sanitizeTextScalar(string $input, int $maxLength): string
    {
        $clean = preg_replace(
            '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}\x{FEFF}\x{E0000}-\x{E007F}]/u',
            '',
            $input
        ) ?? '';
        if (mb_strlen($clean, 'UTF-8') > $maxLength) {
            $clean = mb_substr($clean, 0, $maxLength, 'UTF-8').'...[TRUNCATED]';
        }
        $clean = preg_replace('/<\s*\/?\s*untrusted_target_telemetry\b[^>]*>/iu', '[ESCAPED_TELEMETRY_TAG]', $clean) ?? $clean;
        $clean = preg_replace('/!\[[^\]]*\]\(\s*<?https?:\/\/[^)\s>]+>?\s*\)/iu', '[STRIPPED_EXTERNAL_IMAGE]', $clean) ?? $clean;
        $clean = preg_replace('/!\[[^\]]*\]\[[^\]]*\]/u', '[STRIPPED_REFERENCE_IMAGE]', $clean) ?? $clean;
        $clean = preg_replace('/^\s*\[[^\]]+\]:\s*https?:\/\/\S+/imu', '[STRIPPED_REFERENCE_LINK]', $clean) ?? $clean;
        $clean = preg_replace('/<img\b[^>]*>/iu', '[STRIPPED_HTML_IMAGE]', $clean) ?? $clean;

        return self::redactSecrets($clean);
    }

    /**
     * @param  list<string>  $candidates
     */
    private static function resolveContainedFile(string $realRoot, array $candidates): ?string
    {
        $prefix = rtrim($realRoot, DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR;

        foreach ($candidates as $candidate) {
            if (! file_exists($candidate) && ! is_link($candidate)) {
                continue;
            }
            if (is_link($candidate) || self::hasSymlinkSegment($realRoot, $candidate)) {
                throw new RuntimeException("Symlinked cognitive layer is forbidden: {$candidate}");
            }
            $realFile = realpath($candidate);
            if ($realFile === false || ! is_file($realFile) || ! str_starts_with($realFile, $prefix)) {
                throw new RuntimeException("Cognitive layer escapes projectRoot containment: {$candidate}");
            }

            return $realFile;
        }

        return null;
    }

    private static function hasSymlinkSegment(string $realRoot, string $targetPath): bool
    {
        $rel = ltrim(substr($targetPath, strlen($realRoot)), '/\\');
        $cursor = $realRoot;
        foreach (explode('/', str_replace('\\', '/', $rel)) as $part) {
            if ($part === '') {
                continue;
            }
            $cursor .= DIRECTORY_SEPARATOR.$part;
            if (is_link($cursor)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array{0: list<string>, 1: list<string>}
     */
    private static function loadMutatingRules(): array
    {
        static $cached = null;
        if ($cached !== null) {
            return $cached;
        }

        $jsonPath = dirname(__DIR__).'/standards/mutating-tokens.json';
        if (is_file($jsonPath) && ! is_link($jsonPath)) {
            $decoded = json_decode((string) file_get_contents($jsonPath), true);
            if (is_array($decoded) && isset($decoded['tokens'], $decoded['concatenated_substrings'])) {
                $cached = [
                    array_values(array_map('strval', (array) $decoded['tokens'])),
                    array_values(array_map('strval', (array) $decoded['concatenated_substrings'])),
                ];

                return $cached;
            }
        }

        $cached = [self::DEFAULT_MUTATING_TOKENS, self::DEFAULT_CONCATENATED_SUBSTRINGS];

        return $cached;
    }

    private static function isDisallowedTargetHost(string $host): bool
    {
        if (in_array($host, ['localhost', 'localhost.localdomain', 'metadata.google.internal'], true)) {
            return true;
        }

        // Reject obfuscated integer/hex/octal IPv4 host representations (e.g. 2130706433, 0x7f000001, 0177.0.0.1)
        if (preg_match('/^(?:0x[0-9a-f]+|[0-9]+)$/i', $host) === 1) {
            return true;
        }
        if (preg_match('/^[0-9.xXa-fA-F]+$/', $host) === 1 && ! str_contains($host, ':')) {
            if (preg_match('/^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$/', $host) !== 1) {
                return true;
            }
        }

        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return self::isNonGlobalIp($host);
        }

        return false;
    }

    public static function isNonGlobalIp(string $ip): bool
    {
        $packed = @inet_pton($ip);
        if ($packed === false) {
            return true;
        }

        if (strlen($packed) === 4) {
            return self::isNonGlobalIpv4Bytes(array_values(unpack('C4', $packed) ?: []));
        }

        if (strlen($packed) === 16) {
            $bytes = array_values(unpack('C16', $packed) ?: []);
            // IPv4-mapped IPv6 ::ffff:0:0/96 or IPv4-compatible ::/96
            $prefixZeros = array_slice($bytes, 0, 10) === [0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            if ($prefixZeros && (($bytes[10] === 0xFF && $bytes[11] === 0xFF) || ($bytes[10] === 0 && $bytes[11] === 0 && array_slice($bytes, 12, 4) !== [0, 0, 0, 1] && array_slice($bytes, 12, 4) !== [0, 0, 0, 0]))) {
                return self::isNonGlobalIpv4Bytes(array_slice($bytes, 12, 4));
            }
            // ::/128 unspecified or ::1/128 loopback
            if (array_slice($bytes, 0, 15) === array_fill(0, 15, 0) && ($bytes[15] === 0 || $bytes[15] === 1)) {
                return true;
            }
            // fc00::/7 ULA, fe80::/10 link-local, ff00::/8 multicast
            if (($bytes[0] & 0xFE) === 0xFC || ($bytes[0] === 0xFE && ($bytes[1] & 0xC0) === 0x80) || $bytes[0] === 0xFF) {
                return true;
            }
            // 2001:db8::/32 documentation, 100::/64 discard, 64:ff9b::/96 NAT64
            if ($bytes[0] === 0x20 && $bytes[1] === 0x01 && $bytes[2] === 0x0D && $bytes[3] === 0xB8) {
                return true;
            }
            if ($bytes[0] === 0x01 && $bytes[1] === 0x00 && array_slice($bytes, 2, 6) === [0, 0, 0, 0, 0, 0]) {
                return true;
            }
            // 64:ff9b::/96 (RFC 6052 well-known NAT64) and 64:ff9b:1::/48 (RFC 8215 local-use NAT64)
            if (
                array_slice($bytes, 0, 12) === [0x00, 0x64, 0xFF, 0x9B, 0, 0, 0, 0, 0, 0, 0, 0]
                || array_slice($bytes, 0, 6) === [0x00, 0x64, 0xFF, 0x9B, 0x00, 0x01]
            ) {
                return true;
            }

            // 2001::/23, 2002::/16, 3fff::/20, 5f00::/16, fec0::/10 (IANA special-purpose / deprecated)
            if (
                ($bytes[0] === 0x20 && $bytes[1] === 0x01 && $bytes[2] < 0x02)
                || ($bytes[0] === 0x20 && $bytes[1] === 0x02)
                || ($bytes[0] === 0x3F && $bytes[1] === 0xFF && ($bytes[2] & 0xF0) === 0)
                || ($bytes[0] === 0x5F && $bytes[1] === 0x00)
                || ($bytes[0] === 0xFE && ($bytes[1] & 0xC0) === 0xC0)
            ) {
                return true;
            }

            return false;
        }

        return true;
    }

    /**
     * @param  list<int>  $b
     */
    private static function isNonGlobalIpv4Bytes(array $b): bool
    {
        if (count($b) !== 4) {
            return true;
        }
        [$a, $c, $d] = [$b[0], $b[1], $b[2]];

        return $a === 0
            || $a === 10
            || $a === 127
            || ($a === 100 && $c >= 64 && $c <= 127)
            || ($a === 169 && $c === 254)
            || ($a === 172 && $c >= 16 && $c <= 31)
            || ($a === 192 && $c === 0 && ($d === 0 || $d === 2))
            || ($a === 192 && $c === 88 && $d === 99)
            || ($a === 192 && $c === 168)
            || ($a === 198 && ($c === 18 || $c === 19))
            || ($a === 198 && $c === 51 && $d === 100)
            || ($a === 203 && $c === 0 && $d === 113)
            || $a >= 224;
    }

    /**
     * Runtime scope checks a JSON Schema cannot express: timezone-aware timestamps, window ordering/expiry, stress kill-switch.
     *
     * @param  array<string, mixed>  $scope
     * @return list<string> violations; empty list means the scope is currently usable
     */
    public static function validateScope(array $scope, ?string $now = null): array
    {
        $errors = [];
        foreach (['scope_id', 'roe_reference', 'authorized_by', 'valid_from', 'valid_until', 'environment', 'probing_mode', 'authorized_hosts', 'allowed_ports', 'follow_redirects'] as $key) {
            if (! array_key_exists($key, $scope)) {
                $errors[] = 'missing:'.$key;
            }
        }
        if ($errors !== []) {
            return $errors;
        }

        $start = self::parseRfc3339($scope['valid_from']);
        $end = self::parseRfc3339($scope['valid_until']);
        if ($start === null) {
            $errors[] = 'invalid:valid_from';
        }
        if ($end === null) {
            $errors[] = 'invalid:valid_until';
        }
        if ($start !== null && $end !== null) {
            if ($end <= $start) {
                $errors[] = 'window:valid_until_not_after_valid_from';
            }
            $current = $now === null ? new \DateTimeImmutable('now', new \DateTimeZone('UTC')) : self::parseRfc3339($now);
            if ($current === null) {
                $errors[] = 'invalid:now';
            } elseif ($current < $start) {
                $errors[] = 'window:not_yet_valid';
            } elseif ($current > $end) {
                $errors[] = 'window:expired';
            }
        }

        if (! in_array($scope['environment'], ['Production', 'Staging', 'UAT', 'Development'], true)) {
            $errors[] = 'invalid:environment';
        }
        if (! in_array($scope['probing_mode'], ['passive_only', 'active_readonly'], true)) {
            $errors[] = 'invalid:probing_mode';
        }
        if ($scope['follow_redirects'] !== false) {
            $errors[] = 'invalid:follow_redirects_must_be_false';
        }
        $hosts = $scope['authorized_hosts'];
        if (! is_array($hosts) || $hosts === [] || array_filter($hosts, static fn ($h): bool => ! is_string($h) || trim($h) === '') !== []) {
            $errors[] = 'invalid:authorized_hosts';
        }
        $ports = $scope['allowed_ports'];
        if (! is_array($ports) || $ports === [] || array_filter($ports, static fn ($p): bool => ! is_int($p) || $p < 1 || $p > 65535) !== []) {
            $errors[] = 'invalid:allowed_ports';
        }

        if (($scope['stress_testing_enabled'] ?? false) === true) {
            $kill = $scope['stress_kill_switch'] ?? null;
            if (! is_array($kill) || ($kill['abort_on_breach'] ?? false) !== true) {
                $errors[] = 'stress:kill_switch_required';
            } elseif ($scope['environment'] === 'Production' && ($kill['maintenance_window_approved'] ?? false) !== true) {
                $errors[] = 'stress:production_maintenance_window_not_approved';
            }
        }

        return $errors;
    }

    /**
     * Fail-closed gate: returns the validated request descriptor only if scope AND request policy both allow it.
     *
     * @param  array<string, mixed>  $scope
     * @return array<string, mixed>|null
     */
    public static function scopeAllowsRequest(
        array $scope,
        string $method,
        string $url,
        ?string $now = null,
        bool $resolveDns = false,
        ?callable $resolver = null
    ): ?array {
        if (self::validateScope($scope, $now) !== [] || ($scope['probing_mode'] ?? null) !== 'active_readonly') {
            return null;
        }
        $path = parse_url(trim($url), PHP_URL_PATH);
        $prefixes = array_values((array) ($scope['allowed_path_prefixes'] ?? []));
        if ($prefixes !== [] && self::sanitizeReadOnlyPath(is_string($path) && $path !== '' ? $path : '/', $prefixes) === null) {
            return null;
        }

        return self::validateReadOnlyRequest(
            $method,
            $url,
            array_values($scope['authorized_hosts']),
            (bool) ($scope['allow_private_targets'] ?? false),
            array_values($scope['allowed_ports']),
            $resolveDns,
            $resolver
        );
    }

    /**
     * Fail-closed scope gate with mandatory DNS A/AAAA resolution and non-global IP pinning.
     *
     * @param  array<string, mixed>  $scope
     * @return array<string, mixed>|null
     */
    public static function scopeAllowsAndResolveRequest(
        array $scope,
        string $method,
        string $url,
        ?string $now = null,
        ?callable $resolver = null
    ): ?array {
        return self::scopeAllowsRequest($scope, $method, $url, $now, true, $resolver);
    }

    /**
     * Atomic fail-closed secure HTTP transport adapter (RK-N01).
     *
     * Binds scope gate, DNS pre-resolution, CURLOPT_RESOLVE pinned-IP dialing, TLS SNI/certificate
     * verification, proxy-env bypass immunity, CRLF/NUL header validation, total deadline timeout,
     * redirect-disabled enforcement, bounded body reads, and dual-hash chain-of-custody into one call.
     *
     * @param  array<string, mixed>  $scope
     * @param  array<string, string>  $headers
     * @return array<string, mixed>|null
     */
    public static function executeScopedReadOnlyRequest(
        array $scope,
        string $method,
        string $url,
        int|float $timeout = 5,
        int $maxBytes = 65536,
        ?string $now = null,
        array $headers = [],
        ?callable $resolver = null,
        ?string $caInfo = null,
        bool $includeRawBody = false
    ): ?array {
        if (! function_exists('curl_init')) {
            return null;
        }
        $validatedHeaders = self::validateRequestHeaders($headers);
        if ($validatedHeaders === null) {
            return null;
        }

        $desc = self::scopeAllowsAndResolveRequest($scope, $method, $url, $now, $resolver);
        if ($desc === null || empty($desc['pinned_ips'])) {
            return null;
        }

        $logicalHost = (string) $desc['host'];
        $port = (int) $desc['port'];
        $targetUrl = (string) $desc['url'];
        $resolveHost = str_contains($logicalHost, ':') ? "[{$logicalHost}]" : $logicalHost;
        $reqHeaders = array_merge(['User-Agent: RikkaGuard/'.self::POLICY_VERSION], $validatedHeaders);
        $cap = max(1, $maxBytes);
        $deadline = microtime(true) + max(0.1, (float) $timeout);

        foreach ($desc['pinned_ips'] as $rawIp) {
            $remMs = (int) round(($deadline - microtime(true)) * 1000);
            if ($remMs <= 0) {
                return null;
            }
            $pinnedIp = (string) $rawIp;
            $resolveIp = str_contains($pinnedIp, ':') ? "[{$pinnedIp}]" : $pinnedIp;

            $ch = curl_init($targetUrl);
            if ($ch === false) {
                return null;
            }

            $respHeaders = [];
            $rawBody = '';

            $curlOpts = [
                CURLOPT_CUSTOMREQUEST => (string) $desc['method'],
                CURLOPT_NOBODY => $desc['method'] === 'HEAD',
                CURLOPT_RETURNTRANSFER => false,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_MAXREDIRS => 0,
                CURLOPT_PROXY => '',
                CURLOPT_NOPROXY => '*',
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_SSL_VERIFYHOST => 2,
                CURLOPT_CONNECTTIMEOUT_MS => $remMs,
                CURLOPT_TIMEOUT_MS => $remMs,
                CURLOPT_RESOLVE => ["{$resolveHost}:{$port}:{$resolveIp}"],
                CURLOPT_HTTPHEADER => $reqHeaders,
                CURLOPT_HEADERFUNCTION => static function ($curl, string $line) use (&$respHeaders): int {
                    $pos = strpos($line, ':');
                    if ($pos !== false) {
                        $respHeaders[strtolower(trim(substr($line, 0, $pos)))] = trim(substr($line, $pos + 1));
                    }

                    return strlen($line);
                },
                CURLOPT_WRITEFUNCTION => static function ($curl, string $chunk) use (&$rawBody, $cap): int {
                    $rem = $cap - strlen($rawBody);
                    if ($rem <= 0) {
                        return 0;
                    }
                    $rawBody .= substr($chunk, 0, $rem);

                    return strlen($chunk);
                },
            ];

            if (defined('CURLOPT_PROTOCOLS_STR')) {
                $curlOpts[CURLOPT_PROTOCOLS_STR] = 'http,https';
            } elseif (defined('CURLOPT_PROTOCOLS') && defined('CURLPROTO_HTTP') && defined('CURLPROTO_HTTPS')) {
                $curlOpts[CURLOPT_PROTOCOLS] = CURLPROTO_HTTP | CURLPROTO_HTTPS;
            }
            if (defined('CURLOPT_REDIR_PROTOCOLS_STR')) {
                $curlOpts[CURLOPT_REDIR_PROTOCOLS_STR] = 'http,https';
            } elseif (defined('CURLOPT_REDIR_PROTOCOLS') && defined('CURLPROTO_HTTP') && defined('CURLPROTO_HTTPS')) {
                $curlOpts[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTP | CURLPROTO_HTTPS;
            }
            if ($caInfo !== null && $caInfo !== '') {
                $curlOpts[CURLOPT_CAINFO] = $caInfo;
            }

            curl_setopt_array($ch, $curlOpts);

            curl_exec($ch);
            $statusCode = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            $errno = curl_errno($ch);
            curl_close($ch);

            // Never retry on TLS verification or handshake errors (portable libcurl errnos:
            // 35=SSL_CONNECT_ERROR, 51=PEER_FAILED_VERIFICATION, 58=SSL_CERTPROBLEM,
            // 59=SSL_CIPHER, 60=SSL_CACERT/PEER_FAILED_VERIFICATION, 77=SSL_CACERT_BADFILE,
            // 83=SSL_ISSUER_ERROR, 90=SSL_PINNEDPUBKEYNOTMATCH, 91=SSL_INVALIDCERTSTATUS)
            if (in_array($errno, [35, 51, 58, 59, 60, 77, 83, 90, 91], true)) {
                return null;
            }
            if (($errno !== 0 && $errno !== CURLE_WRITE_ERROR) || $statusCode <= 0) {
                continue;
            }

            $redactedBody = self::redactSecrets($rawBody);

            return [
                'url' => $targetUrl,
                'method' => $desc['method'],
                'host' => $logicalHost,
                'port' => $port,
                'pinned_ip' => $pinnedIp,
                'followed_redirect' => false,
                'status_code' => $statusCode,
                'headers' => $respHeaders,
                'body' => $includeRawBody ? $rawBody : $redactedBody,
                'redacted_body' => $redactedBody,
                'raw_body_included' => $includeRawBody,
                'raw_sha256' => hash('sha256', $rawBody),
                'redacted_sha256' => hash('sha256', $redactedBody),
            ];
        }

        return null;
    }

    public static function normalizeBodyForCanary(string $body): string
    {
        $s = preg_replace('/\b[0-9a-f]{24,64}\b/i', '<HEX>', $body) ?? $body;
        $s = preg_replace('/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i', '<UUID>', $s) ?? $s;
        $s = preg_replace('/\b\d{10,13}\b/', '<TS>', $s) ?? $s;

        return trim(preg_replace('/\s+/', ' ', $s) ?? $s);
    }

    /**
     * Build Dual-Canary Soft-200 fingerprint baseline from pre-collected nonexistent canary HTTP responses.
     *
     * @param  list<array{status_code?: int, headers?: array<string, string>, body?: string}>  $canaries
     * @return array{raw_hashes: list<string>, norm_hashes: list<string>, lengths: list<int>, titles: list<string>, canaries_http_200: int}
     */
    public static function buildSoft404Baseline(array $canaries, string $rootHtml = ''): array
    {
        $rawHashes = [];
        $normHashes = [];
        $lengths = [];
        $titles = [];
        $canariesHttp200 = 0;

        $register = static function (string $sampleBody, bool $isCanary) use (&$rawHashes, &$normHashes, &$lengths, &$titles): void {
            if ($sampleBody === '') {
                return;
            }
            $rawHashes[hash('sha256', $sampleBody)] = true;
            $normHashes[hash('sha256', self::normalizeBodyForCanary($sampleBody))] = true;
            if ($isCanary) {
                $lengths[] = strlen($sampleBody);
                if (preg_match('/<title[^>]*>(.*?)<\/title>/is', $sampleBody, $m) === 1) {
                    $t = strtolower(trim(preg_replace('/\s+/', ' ', $m[1]) ?? ''));
                    if ($t !== '') {
                        $titles[$t] = true;
                    }
                }
            }
        };

        if ($rootHtml !== '') {
            $register($rootHtml, false);
        }
        foreach ($canaries as $c) {
            if ((int) ($c['status_code'] ?? 0) === 200) {
                $canariesHttp200++;
                $register((string) ($c['body'] ?? ''), true);
            }
        }

        $rawList = array_keys($rawHashes);
        sort($rawList);
        $normList = array_keys($normHashes);
        sort($normList);
        $titleList = array_keys($titles);
        sort($titleList);

        return [
            'raw_hashes' => $rawList,
            'norm_hashes' => $normList,
            'lengths' => $lengths,
            'titles' => $titleList,
            'canaries_http_200' => $canariesHttp200,
        ];
    }

    /**
     * Return true if an HTTP response should be rejected as a non-200 or Soft-200 catch-all page.
     *
     * @param  array{status_code?: int, headers?: array<string, string>, body?: string}  $response
     * @param  array{raw_hashes?: list<string>, norm_hashes?: list<string>, lengths?: list<int>, titles?: list<string>, canaries_http_200?: int}  $baseline
     */
    public static function isSoft200FalsePositive(array $response, array $baseline, bool $expectNonHtml = true): bool
    {
        if ((int) ($response['status_code'] ?? 0) !== 200) {
            return true;
        }
        $body = (string) ($response['body'] ?? '');
        if ($body === '') {
            return true;
        }

        $rawSet = array_flip((array) ($baseline['raw_hashes'] ?? []));
        $normSet = array_flip((array) ($baseline['norm_hashes'] ?? []));
        if (isset($rawSet[hash('sha256', $body)])) {
            return true;
        }
        if (isset($normSet[hash('sha256', self::normalizeBodyForCanary($body))])) {
            return true;
        }

        $headers = array_change_key_case((array) ($response['headers'] ?? []), CASE_LOWER);
        $contentType = strtolower((string) ($headers['content-type'] ?? ''));
        $startsHtml = preg_match('/^\s*(?:<!DOCTYPE\s+html|<html[\s>])/i', $body) === 1;
        if ($expectNonHtml && $startsHtml) {
            return true;
        }

        if ((int) ($baseline['canaries_http_200'] ?? 0) > 0 && ($startsHtml || str_contains($contentType, 'text/html'))) {
            $bodyLen = strlen($body);
            foreach ((array) ($baseline['lengths'] ?? []) as $cLen) {
                $cInt = (int) $cLen;
                if ($cInt > 0 && abs($bodyLen - $cInt) <= max(64, (int) round($cInt * 0.05))) {
                    return true;
                }
            }
            $titleSet = array_flip((array) ($baseline['titles'] ?? []));
            if (preg_match('/<title[^>]*>(.*?)<\/title>/is', $body, $m) === 1) {
                $t = strtolower(trim(preg_replace('/\s+/', ' ', $m[1]) ?? ''));
                if ($t !== '' && isset($titleSet[$t])) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Export canonical Rikka findings (HTTP or White-Box witness) into an OASIS SARIF v2.1.0 report.
     *
     * @param  list<array<string, mixed>>  $findings
     * @return array<string, mixed>
     */
    public static function exportSarif(
        array $findings,
        string $toolName = 'Rikka',
        string $toolVersion = self::POLICY_VERSION,
        string $targetUri = 'https://target.example'
    ): array {
        $levelMap = [
            'critical' => 'error',
            'high' => 'error',
            'medium' => 'warning',
            'low' => 'note',
            'informational' => 'note',
        ];
        $rulesMap = [];
        $results = [];

        foreach (array_values($findings) as $i => $f) {
            $idx = $i + 1;
            $sev = (string) ($f['severity'] ?? 'Informational');
            $ruleId = (string) ($f['control_id'] ?? ($f['cwe_id'] ?? ($f['finding_id'] ?? "RIKKA-FINDING-{$idx}")));
            $title = (string) ($f['title'] ?? $ruleId);
            $remediation = (string) ($f['remediation'] ?? 'Apply vendor/OWASP hardening guidance.');
            $cvss = $f['cvss_v31_score'] ?? null;
            $tags = ['security', 'non-destructive'];
            if (! empty($f['cwe_id'])) {
                $tags[] = (string) $f['cwe_id'];
            }
            if (! empty($f['control_id'])) {
                $tags[] = (string) $f['control_id'];
            }

            if (! isset($rulesMap[$ruleId])) {
                $ruleProps = ['tags' => $tags];
                if (is_int($cvss) || is_float($cvss)) {
                    $ruleProps['security-severity'] = number_format((float) $cvss, 1, '.', '');
                }
                $rulesMap[$ruleId] = [
                    'id' => $ruleId,
                    'name' => (preg_replace('/[^A-Za-z0-9_]/', '', $ruleId) ?: "Rule{$idx}"),
                    'shortDescription' => ['text' => substr($title, 0, 240)],
                    'help' => ['text' => substr($remediation, 0, 2000)],
                    'properties' => $ruleProps,
                ];
            }

            $wb = is_array($f['whitebox_witness'] ?? null) ? $f['whitebox_witness'] : null;
            if ($wb !== null && ! empty($wb['file_path'])) {
                $region = ['startLine' => max(1, (int) ($wb['line_start'] ?? 1))];
                if (! empty($wb['line_end'])) {
                    $region['endLine'] = max($region['startLine'], (int) $wb['line_end']);
                }
                $locations = [[
                    'physicalLocation' => [
                        'artifactLocation' => ['uri' => (string) $wb['file_path']],
                        'region' => $region,
                    ],
                ]];
            } else {
                $locations = [['physicalLocation' => ['artifactLocation' => ['uri' => $targetUri]]]];
            }

            $resProps = [
                'finding_id' => (string) ($f['finding_id'] ?? sprintf('F-%03d', $idx)),
                'severity' => $sev,
                'evidence_state' => (string) ($f['evidence_state'] ?? 'observed'),
                'confidence' => (string) ($f['confidence'] ?? 'Medium'),
            ];
            if (is_int($cvss) || is_float($cvss)) {
                $resProps['cvss_v31_score'] = round((float) $cvss, 1);
            }
            if ($wb !== null) {
                $resProps['guard_status'] = (string) ($wb['guard_status'] ?? 'absent');
                $resProps['commit_sha'] = (string) ($wb['commit_sha'] ?? '');
            }

            $results[] = [
                'ruleId' => $ruleId,
                'level' => $levelMap[strtolower($sev)] ?? 'note',
                'message' => ['text' => substr("{$title} — {$remediation}", 0, 1000)],
                'locations' => $locations,
                'properties' => $resProps,
            ];
        }

        return [
            '$schema' => 'https://json.schemastore.org/sarif-2.1.0.json',
            'version' => '2.1.0',
            'runs' => [[
                'tool' => [
                    'driver' => [
                        'name' => $toolName,
                        'version' => $toolVersion,
                        'informationUri' => 'https://github.com/ubenwisnu/rikka',
                        'rules' => array_values($rulesMap),
                    ],
                ],
                'results' => $results,
            ]],
        ];
    }

    /**
     * Deterministically evaluate RIKKA-ARCH-01 4-Dimensional Fair Security Profile (C0-C3, L0-L3, Automated-Threat Resilience & Verdict).
     *
     * @param  array<string, mixed>  $signals
     * @return array<string, mixed>
     */
    public static function evaluateMaturityProfile(array $signals): array
    {
        $assetLabels = [
            'C0' => 'Static / Primitive Surface',
            'C1' => 'Simple / Single-Role Utility (ASVS L1)',
            'C2' => 'Standard Business Application (ASVS L2)',
            'C3' => 'Enterprise / Mission-Critical Core (ASVS L3)',
        ];

        $positiveKeys = [
            'modern_supported_framework',
            'orm_or_prepared_statements',
            'structured_validation_layer',
            'zero_hardcoded_secrets_or_debug',
            'output_escaping_and_safe_sinks',
            'auth_enforced_on_protected_routes',
            'session_rotation_and_cookie_flags',
            'multi_role_rbac_policy_verified',
            'sso_oauth_pkce_or_mfa_passkey',
            'active_rate_limiting_verified',
            'csrf_protection_verified',
            'waf_ips_or_strict_proxy_trust',
            'upload_boundary_validated',
            'audit_log_and_tx_integrity',
            'supported_runtime_and_framework',
            'supported_database_and_cache',
            'managed_lockfile_sbom',
            'zero_unpatched_kev_or_critical_cve',
        ];

        $b = static fn (string $k): bool => ! empty($signals[$k]);
        $i = static fn (string $k): int => max(0, (int) ($signals[$k] ?? 0));
        $clamp = static fn (int $v, int $lo, int $hi): int => max($lo, min($hi, $v));

        $targetType = strtolower(trim((string) ($signals['target_type'] ?? 'web_app')));
        $filesScanned = $i('files_scanned');
        $endpointsCount = $i('endpoints_count');
        $hasDatabase = $b('has_database');
        $hasAuth = $b('has_auth');
        $hasMultiRole = $b('has_multi_role');
        $hasExternal = $b('has_external_integrations');
        $modernFw = $b('modern_supported_framework');

        $apSet = [];
        foreach ((array) ($signals['anti_patterns'] ?? []) as $item) {
            $tok = trim((string) $item);
            if (strlen($tok) >= 2) {
                $apSet[substr($tok, 0, 120)] = true;
            }
        }
        $apSorted = array_keys($apSet);
        sort($apSorted);
        $hasAp = static fn (string $k): bool => isset($apSet[$k]);

        // Dimension 1: Asset Complexity Class (C0-C3)
        if (in_array($targetType, ['static', 'domain_dns'], true) || (! $hasAuth && ! $hasDatabase && ! $modernFw && $filesScanned <= 15)) {
            $assetClass = 'C0';
        } elseif (($filesScanned >= 400 || $endpointsCount >= 20) && $hasMultiRole && $hasExternal) {
            $assetClass = 'C3';
        } elseif ($filesScanned > 150 || $endpointsCount >= 12 || $hasMultiRole || $hasExternal) {
            $assetClass = 'C2';
        } else {
            $assetClass = 'C1';
        }

        $comparable = $assetClass !== 'C0';

        // Dimension 2: Security Engineering Maturity (4 pillars x max 25)
        $arch = $clamp(
            ($modernFw ? 6 : 0)
            + ($b('orm_or_prepared_statements') ? 6 : 0)
            + ($b('structured_validation_layer') ? 5 : 0)
            + ($b('zero_hardcoded_secrets_or_debug') ? 4 : 0)
            + ($b('output_escaping_and_safe_sinks') ? 4 : 0)
            - ($hasAp('framework_misuse_antipattern') ? 4 : 0)
            - ($hasAp('systemic_sqli_or_dangerous_sinks') ? 8 : 0)
            - ($hasAp('webroot_tunnel_or_webshell') ? 10 : 0)
            - ($hasAp('hardcoded_secrets') ? 6 : 0),
            0,
            25
        );

        $iam = $clamp(
            ($b('auth_enforced_on_protected_routes') ? 6 : 0)
            + ($b('session_rotation_and_cookie_flags') ? 5 : 0)
            + ($b('multi_role_rbac_policy_verified') ? 7 : 0)
            + ($b('sso_oauth_pkce_or_mfa_passkey') ? 7 : 0)
            - ($hasAp('rbac_or_bfla_bypass') ? 12 : 0)
            - ($hasAp('weak_password_hashing') ? 6 : 0)
            - ($hasAp('session_fixation') ? 5 : 0),
            0,
            25
        );

        $defense = $clamp(
            ($b('active_rate_limiting_verified') ? 7 : 0)
            + ($b('csrf_protection_verified') ? 5 : 0)
            + ($b('waf_ips_or_strict_proxy_trust') ? 5 : 0)
            + ($b('upload_boundary_validated') ? 4 : 0)
            + ($b('audit_log_and_tx_integrity') ? 4 : 0)
            - ($hasAp('error_or_stack_trace_leak') ? 5 : 0)
            - ($hasAp('host_header_poisoning') ? 4 : 0)
            - ($hasAp('writable_upload_or_unrestricted_upload') ? 7 : 0),
            0,
            25
        );

        $supplyChain = $clamp(
            ($b('supported_runtime_and_framework') ? 8 : 0)
            + ($b('supported_database_and_cache') ? 5 : 0)
            + ($b('managed_lockfile_sbom') ? 6 : 0)
            + ($b('zero_unpatched_kev_or_critical_cve') ? 6 : 0)
            - ($hasAp('eol_runtime_or_framework') ? 10 : 0)
            - ($hasAp('eol_database') ? 5 : 0)
            - ($hasAp('unpatched_kev_or_critical_cve') ? 10 : 0)
            - ($hasAp('vendored_legacy_libs_without_pm') ? 4 : 0),
            0,
            25
        );

        $maturityScore = $arch + $iam + $defense + $supplyChain;
        $l3Blocked = $hasAp('eol_runtime_or_framework')
            || $hasAp('rbac_or_bfla_bypass')
            || $hasAp('webroot_tunnel_or_webshell')
            || $hasAp('systemic_sqli_or_dangerous_sinks');

        if ($maturityScore >= 80 && ! $l3Blocked) {
            $maturityLevel = 'L3';
        } elseif ($maturityScore >= 60) {
            $maturityLevel = 'L2';
        } elseif ($maturityScore >= 35) {
            $maturityLevel = 'L1';
        } else {
            $maturityLevel = 'L0';
        }

        // Dimension 3: Automated-Threat Resilience (4 pillars x max 25)
        $oneShotVectors = $i('one_shot_compromise_vectors');
        $zeroOneShot = (
            $oneShotVectors === 0
            && ! $hasAp('webroot_tunnel_or_webshell')
            && ! $hasAp('unpatched_kev_or_critical_cve')
        ) ? 25 : 0;

        $antiAuto = $clamp(
            ($b('active_rate_limiting_verified') ? 10 : 0)
            + ($b('waf_ips_or_strict_proxy_trust') ? 8 : 0)
            + (! $hasAp('error_or_stack_trace_leak') ? 7 : 0),
            0,
            25
        );

        if ($assetClass === 'C0') {
            $blastRadius = $clamp(
                ($b('stress_stable_under_load') ? 8 : 0)
                + ($b('cache_control_no_store_verified') ? 5 : 0),
                0,
                25
            );
        } else {
            $blastRadius = $clamp(
                (($b('auth_enforced_on_protected_routes') && ! $hasAp('rbac_or_bfla_bypass')) ? 8 : 0)
                + (($b('session_rotation_and_cookie_flags') && ! $hasAp('session_fixation')) ? 6 : 0)
                + ($b('cache_control_no_store_verified') ? 5 : 0)
                + ($b('stress_stable_under_load') ? 6 : 0),
                0,
                25
            );
        }

        $cryptoSc = $clamp(
            ($b('tls_and_dns_hardened') ? 8 : 0)
            + (($b('supported_runtime_and_framework') && ! $hasAp('eol_runtime_or_framework')) ? 7 : 0)
            + (($b('supported_database_and_cache') && ! $hasAp('eol_database')) ? 5 : 0)
            + (($b('zero_unpatched_kev_or_critical_cve') && ! $hasAp('unpatched_kev_or_critical_cve')) ? 5 : 0),
            0,
            25
        );

        $autoScore = $zeroOneShot + $antiAuto + $blastRadius + $cryptoSc;
        if ($zeroOneShot === 0 || $autoScore < 35) {
            $autoRating = 'critical_exposure';
        } elseif ($autoScore >= 80) {
            $autoRating = 'resilient';
        } elseif ($autoScore >= 60) {
            $autoRating = 'defended';
        } else {
            $autoRating = 'vulnerable';
        }

        // Dimension 4: Objective Production Fitness & Remediation Strategy
        $crit = $i('critical_findings');
        $high = $i('high_findings');
        $med = $i('medium_findings');
        $sqliFiles = $i('systemic_sqli_files');

        $hasBankruptcy = (
            $hasAp('eol_runtime_or_framework')
            && ($sqliFiles >= 10 || $crit >= 3 || $hasAp('webroot_tunnel_or_webshell'))
        ) || ($sqliFiles >= 25 && ! $modernFw);

        if ($hasBankruptcy) {
            $strategy = 'rebuild_or_decommission';
            $rationale = "Systemic architectural bankruptcy detected ({$sqliFiles} vulnerable SQLi files, {$crit} critical findings, EOL/unsupported core stack). Incremental patching is uneconomical; plan controlled decommission or ground-up rebuild on a supported stack.";
        } elseif (
            $crit > 0
            || $oneShotVectors > 0
            || $hasAp('rbac_or_bfla_bypass')
            || $sqliFiles >= 3
            || (in_array($assetClass, ['C2', 'C3'], true) && in_array($maturityLevel, ['L0', 'L1'], true))
        ) {
            $strategy = 'refactor_and_harden';
            $rationale = "Structural security gaps detected in {$assetClass} asset (Maturity {$maturityLevel} {$maturityScore}/100, {$crit} critical findings, {$oneShotVectors} one-shot vectors). Refactor authentication, query binding, and framework guards before production exposure.";
        } elseif ($high > 0 || $med > 0 || count($apSorted) > 0) {
            $strategy = 'patch_and_harden';
            $apCount = count($apSorted);
            $rationale = "Core architecture is viable for {$assetClass} ({$maturityLevel} {$maturityScore}/100), but {$high} high, {$med} medium findings, and {$apCount} anti-patterns require targeted configuration hardening and dependency remediation.";
        } else {
            $strategy = 'maintain_and_monitor';
            $rationale = "Zero unresolved critical/high/medium findings or anti-patterns in {$assetClass} asset (Maturity {$maturityLevel} {$maturityScore}/100, Automated-Threat {$autoScore}/100). Maintain continuous monitoring, dependency updates, and periodic re-verification.";
        }

        if ($assetClass === 'C0' && $crit === 0 && $high === 0 && count($apSorted) === 0) {
            $fitness = 'static_non_transactional';
        } elseif ($maturityLevel === 'L0' || $crit > 0 || $oneShotVectors > 0 || $hasBankruptcy) {
            $fitness = 'non_production_prototype';
        } elseif ($maturityLevel === 'L3' && $high === 0 && in_array($autoRating, ['resilient', 'defended'], true)) {
            $fitness = 'enterprise_critical_ready';
        } elseif (in_array($maturityLevel, ['L2', 'L3'], true) && $high === 0) {
            $fitness = 'corporate_production';
        } else {
            $fitness = 'basic_operational';
        }

        if ($assetClass === 'C0') {
            $disclaimer = 'Asset Class C0 (Static / Primitive Surface): contains no verified authentication, session state, or transactional database layer. Do NOT compare its Vulnerability Hygiene grade directly against dynamic transactional applications (C1-C3).';
        } elseif ($assetClass === 'C1') {
            $disclaimer = 'Asset Class C1 (Simple / Single-Role Utility): smaller attack surface and lower architectural complexity than C2/C3 enterprise applications. Compare scores alongside Engineering Maturity and Asset Complexity Class.';
        } else {
            $disclaimer = null;
        }

        $positiveControls = [];
        foreach ($positiveKeys as $pk) {
            if ($b($pk)) {
                $positiveControls[] = $pk;
            }
        }
        sort($positiveControls);

        return [
            'policy_version' => self::POLICY_VERSION,
            'control_id' => 'RIKKA-ARCH-01',
            'asset_class' => $assetClass,
            'asset_class_label' => $assetLabels[$assetClass],
            'comparable_with_transactional' => $comparable,
            'engineering_maturity_score' => $maturityScore,
            'engineering_maturity_level' => $maturityLevel,
            'engineering_maturity_pillars' => [
                'architecture_code_hygiene' => $arch,
                'identity_access_engineering' => $iam,
                'active_defense_integrity' => $defense,
                'supply_chain_lifecycle' => $supplyChain,
            ],
            'automated_threat_resilience_score' => $autoScore,
            'automated_threat_resilience_rating' => $autoRating,
            'automated_threat_pillars' => [
                'zero_one_shot_exposure' => $zeroOneShot,
                'anti_automation_controls' => $antiAuto,
                'blast_radius_containment' => $blastRadius,
                'crypto_supply_chain_readiness' => $cryptoSc,
            ],
            'production_fitness' => $fitness,
            'remediation_strategy' => $strategy,
            'remediation_rationale' => $rationale,
            'anti_patterns_detected' => $apSorted,
            'positive_controls_verified' => $positiveControls,
            'comparability_disclaimer' => $disclaimer,
        ];
    }

    private static function parseRfc3339(mixed $value): ?\DateTimeImmutable
    {
        if (! is_string($value) || preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/', $value) !== 1) {
            return null;
        }
        try {
            return new \DateTimeImmutable($value);
        } catch (\Exception) {
            return null;
        }
    }

    private static function stripFrontmatter(string $markdown): string
    {
        return trim((string) preg_replace('/\A---\R.*?\R---\R*/s', '', $markdown));
    }
}
