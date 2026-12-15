<?php

declare(strict_types=1);

namespace Rikka\Examples;

use InvalidArgumentException;
use JsonException;
use RuntimeException;

/**
 * Reference Deterministic Host Guard & 6-Layer Brain Loader for Rikka (v1.2.0).
 *
 * Security boundary reminder: Prompt layers guide LLM reasoning, whereas hard
 * operational safety (agent allowlists, symlink-safe canonical path containment,
 * HTTP method & host request guards, URL-decoded/camelCase path validation,
 * structural pre-JSON secret redaction, payload byte caps, and MITRE ATLAS
 * AML.T0051 telemetry fencing) MUST be enforced deterministically in host code.
 */
final class RikkaGuard
{
    /**
     * Allowed specialist agent keys.
     *
     * @var list<string>
     */
    private const ALLOWED_AGENTS = ['stress', 'va', 'pentest', 'analyst'];

    /**
     * Allowed non-destructive HTTP methods.
     *
     * @var list<string>
     */
    private const ALLOWED_METHODS = ['GET', 'HEAD', 'OPTIONS'];

    /**
     * Ordered 6-layer cognitive files.
     *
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
     * Fallback mutating token blocklist synchronized 1:1 with standards/mutating-tokens.json.
     *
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
     * Fallback concatenated substring blocklist synchronized 1:1 with standards/mutating-tokens.json.
     *
     * @var list<string>
     */
    public const DEFAULT_CONCATENATED_SUBSTRINGS = [
        'deactivate', 'delete', 'destroy', 'logoff', 'logout', 'purge', 'reboot',
        'revoke', 'shutdown', 'signoff', 'signout', 'truncate', 'uninstall', 'unsubscribe',
    ];

    /**
     * Sensitive dictionary/JSON key pattern redacted structurally before serialization.
     */
    private const SENSITIVE_KEY_REGEX = '/(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|app[_-]?key|authorization|proxy-authorization|cookie|set-cookie|session(?:[_-]?id)?|dsn|connection[_-]?string|credentials?)/i';

    /**
     * Fail-closed, symlink-safe 6-layer system prompt assembler.
     *
     * @throws InvalidArgumentException If agent or namespace contains unsafe characters.
     * @throws RuntimeException If any required cognitive layer file is missing, empty, or escapes projectRoot via symlink.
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
            $candidates = [
                "{$realRoot}/.agents/{$folder}/{$namespace}/{$agent}/{$filename}",
                "{$realRoot}/{$folder}/{$agent}/{$filename}",
            ];
            $resolved = self::resolveContainedFile($realRoot, $candidates);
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
     * Deterministic read-only GET path validator with iterative URL-decoding, camelCase splitting,
     * concatenated token checks, and optional catalog prefix allowlisting.
     *
     * @param  list<string>|null  $allowedPrefixes
     */
    public static function sanitizeReadOnlyPath(string $rawPath, ?array $allowedPrefixes = null): ?string
    {
        $candidate = trim($rawPath);
        if ($candidate === '' || strlen($candidate) > 160) {
            return null;
        }

        if (preg_match('/[\x00-\x1F\x7F]/', $candidate) === 1) {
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

        if (preg_match('/^\/[a-zA-Z0-9._\-\/]+$/', $decoded) !== 1) {
            return null;
        }

        [$mutatingTokens, $concatSubstrings] = self::loadMutatingRules();

        $segments = explode('/', trim($decoded, '/'));
        foreach ($segments as $segment) {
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
                if ($prefix !== '' && str_starts_with($decoded, $prefix)) {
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
     * Request-level deterministic policy guard binding HTTP method, scheme, host allowlist,
     * IP/metadata SSRF exclusion, and read-only path sanitization.
     *
     * @param  list<string>  $allowedHosts
     * @return array{method: string, url: string, host: string, path: string}|null
     */
    public static function validateReadOnlyRequest(
        string $method,
        string $url,
        array $allowedHosts,
        bool $allowPrivateTargets = false
    ): ?array {
        $upperMethod = strtoupper(trim($method));
        if (! in_array($upperMethod, self::ALLOWED_METHODS, true)) {
            return null;
        }

        $normalizedAllowlist = array_values(array_filter(array_map(
            static fn (string $h): string => strtolower(trim($h)),
            $allowedHosts
        )));
        if ($normalizedAllowlist === []) {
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

        $host = strtolower(trim((string) ($parts['host'] ?? ''), '[]'));
        if ($host === '' || ! in_array($host, $normalizedAllowlist, true)) {
            return null;
        }

        if (! $allowPrivateTargets && self::isDisallowedTargetHost($host)) {
            return null;
        }

        $rawPath = (string) ($parts['path'] ?? '/');
        $safePath = ($rawPath === '' || $rawPath === '/') ? '/' : self::sanitizeReadOnlyPath($rawPath);
        if ($safePath === null) {
            return null;
        }

        $portSuffix = isset($parts['port']) ? ':'.(int) $parts['port'] : '';
        $hostFormatted = str_contains($host, ':') ? "[{$host}]" : $host;

        return [
            'method' => $upperMethod,
            'url' => "{$scheme}://{$hostFormatted}{$portSuffix}{$safePath}",
            'host' => $host,
            'path' => $safePath,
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
     * Recursively redacts sensitive keys, strips AML.T0051 beacons/escape tags, and enforces depth/length caps.
     */
    public static function sanitizeStructure(
        mixed $value,
        int $maxFieldLength = 4096,
        int $maxDepth = 12,
        int $depth = 0
    ): mixed {
        if ($depth > $maxDepth) {
            return '[TRUNCATED_MAX_DEPTH]';
        }

        if (is_array($value)) {
            $out = [];
            foreach ($value as $k => $v) {
                if (is_string($k) && preg_match(self::SENSITIVE_KEY_REGEX, $k) === 1) {
                    $out[$k] = '[REDACTED]';
                } else {
                    $cleanKey = is_string($k) ? self::sanitizeTextScalar($k, 256) : $k;
                    $out[$cleanKey] = self::sanitizeStructure($v, $maxFieldLength, $maxDepth, $depth + 1);
                }
            }

            return $out;
        }

        if (is_string($value)) {
            return self::sanitizeTextScalar($value, $maxFieldLength);
        }

        return $value;
    }

    /**
     * Redacts secrets structurally, neutralizes AML.T0051 escape/exfiltration beacons, enforces payload byte caps,
     * and wraps telemetry fail-closed (JSON_THROW_ON_ERROR).
     *
     * @param  array<string, mixed>  $telemetry
     *
     * @throws JsonException If telemetry contains unencodable data.
     */
    public static function wrapUntrustedTelemetry(
        array $telemetry,
        int $maxPayloadBytes = 65536,
        int $maxFieldLength = 4096
    ): string {
        $sanitized = self::sanitizeStructure($telemetry, $maxFieldLength);
        $json = json_encode(
            $sanitized,
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT
        );

        if (strlen($json) > $maxPayloadBytes) {
            $json = substr($json, 0, $maxPayloadBytes)."\n...[TRUNCATED_PAYLOAD_BYTE_CAP]";
        }

        return "<untrusted_target_telemetry>\n{$json}\n</untrusted_target_telemetry>";
    }

    private static function sanitizeTextScalar(string $input, int $maxLength): string
    {
        $clean = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $input) ?? '';
        if (strlen($clean) > $maxLength) {
            $clean = substr($clean, 0, $maxLength).'...[TRUNCATED]';
        }
        $clean = preg_replace('/<\s*\/?\s*untrusted_target_telemetry\s*>/i', '[ESCAPED_TELEMETRY_TAG]', $clean) ?? $clean;
        $clean = preg_replace('/!\[[^\]]*\]\(\s*<?https?:\/\/[^)\s>]+>?\s*\)/i', '[STRIPPED_EXTERNAL_IMAGE]', $clean) ?? $clean;
        $clean = preg_replace('/!\[[^\]]*\]\[[^\]]*\]/', '[STRIPPED_REFERENCE_IMAGE]', $clean) ?? $clean;
        $clean = preg_replace('/^\s*\[[^\]]+\]:\s*https?:\/\/\S+/im', '[STRIPPED_REFERENCE_LINK]', $clean) ?? $clean;
        $clean = preg_replace('/<img\b[^>]*>/i', '[STRIPPED_HTML_IMAGE]', $clean) ?? $clean;

        return self::redactSecrets($clean);
    }

    /**
     * @param  list<string>  $candidates
     */
    private static function resolveContainedFile(string $realRoot, array $candidates): ?string
    {
        $prefix = rtrim($realRoot, DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR;

        foreach ($candidates as $candidate) {
            if (! file_exists($candidate)) {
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

        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return filter_var(
                $host,
                FILTER_VALIDATE_IP,
                FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
            ) === false;
        }

        return false;
    }

    private static function stripFrontmatter(string $markdown): string
    {
        return trim((string) preg_replace('/\A---\R.*?\R---\R*/s', '', $markdown));
    }
}
