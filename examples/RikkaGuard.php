<?php

declare(strict_types=1);

namespace Rikka\Examples;

use InvalidArgumentException;
use RuntimeException;

/**
 * Reference Deterministic Host Guard & 6-Layer Brain Loader for Rikka (v1.1.0).
 *
 * Security boundary reminder: Prompt layers guide LLM reasoning, whereas hard
 * operational safety (agent allowlists, fail-closed layer loading, URL-decoded
 * read-only path validation, secret redaction, and MITRE ATLAS AML.T0051
 * telemetry fencing) MUST be enforced deterministically in host code.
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
     * Forbidden state-mutating segment tokens in candidate read-only paths.
     *
     * @var list<string>
     */
    private const MUTATING_TOKENS = [
        'delete',
        'destroy',
        'logout',
        'signout',
        'reset',
        'wipe',
        'exec',
        'execute',
        'drop',
        'remove',
        'truncate',
        'purge',
        'revoke',
        'kill',
        'flush',
        'install',
        'seed',
        'migrate',
        'artisan',
    ];

    /**
     * Fail-closed 6-layer system prompt assembler.
     *
     * @throws InvalidArgumentException If agent or namespace contains unsafe characters.
     * @throws RuntimeException If any required cognitive layer file is missing.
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

        $root = rtrim($projectRoot, '/\\');
        $sections = [];

        foreach (self::LAYERS as $folder => $filename) {
            $syncedPath = "{$root}/.agents/{$folder}/{$namespace}/{$agent}/{$filename}";
            $repoPath = "{$root}/{$folder}/{$agent}/{$filename}";
            $resolved = is_file($syncedPath) ? $syncedPath : (is_file($repoPath) ? $repoPath : null);

            if ($resolved === null) {
                throw new RuntimeException("Missing required Rikka cognitive layer [{$folder}/{$agent}/{$filename}].");
            }

            $content = self::stripFrontmatter((string) file_get_contents($resolved));
            if ($content === '') {
                throw new RuntimeException("Empty Rikka cognitive layer [{$resolved}].");
            }

            $sections[] = $content;
        }

        $syncedTaxonomy = "{$root}/.agents/memorys/{$namespace}/attack-taxonomy/MEMORY.md";
        $repoTaxonomy = "{$root}/memorys/attack-taxonomy/MEMORY.md";
        $taxonomyPath = is_file($syncedTaxonomy) ? $syncedTaxonomy : (is_file($repoTaxonomy) ? $repoTaxonomy : null);

        if ($taxonomyPath === null) {
            throw new RuntimeException('Missing required Rikka shared attack-taxonomy/MEMORY.md.');
        }

        $sections[] = self::stripFrontmatter((string) file_get_contents($taxonomyPath));

        return implode("\n\n---\n\n", $sections);
    }

    /**
     * Deterministic read-only GET path validator with iterative URL-decoding.
     *
     * Returns normalized clean path on success, or null if unsafe.
     */
    public static function sanitizeReadOnlyPath(string $rawPath): ?string
    {
        $candidate = trim($rawPath);
        if ($candidate === '' || strlen($candidate) > 160) {
            return null;
        }

        if (preg_match('/[\x00-\x1F\x7F]/', $candidate) === 1) {
            return null;
        }

        // Iteratively URL-decode up to 3 passes to catch %2e%2e and double-encoding.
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

        // Reject remaining percent-encoded sequences, external URLs, backslashes, queries, fragments, or //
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

        $segments = explode('/', trim($decoded, '/'));
        foreach ($segments as $segment) {
            if ($segment === '.' || $segment === '..') {
                return null;
            }

            $tokens = preg_split('/[._-]+/', strtolower($segment)) ?: [];
            foreach ($tokens as $token) {
                if (in_array($token, self::MUTATING_TOKENS, true)) {
                    return null;
                }
            }
        }

        return $decoded;
    }

    /**
     * Deterministically redacts common credential, token, and private-key patterns.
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
            '/\bxox[baprs]-[A-Za-z0-9\-]{12,}\b/' => '[REDACTED_SLACK_TOKEN]',
            '/\b((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|app[_-]?key|db[_-]?password)\s*[:=]\s*["\']?)([^\s"\',;}{)\]]{3,})(["\']?)/i' => '$1[REDACTED]$3',
        ];

        $redacted = $text;
        foreach ($patterns as $regex => $replacement) {
            $redacted = preg_replace($regex, $replacement, $redacted) ?? $redacted;
        }

        return $redacted;
    }

    /**
     * Redacts secrets, neutralizes AML.T0051 escape/exfiltration tokens, and wraps telemetry.
     *
     * @param  array<string, mixed>  $telemetry
     */
    public static function wrapUntrustedTelemetry(array $telemetry): string
    {
        $json = json_encode($telemetry, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
        $clean = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', (string) $json) ?? '';
        $clean = preg_replace('/<\s*\/?\s*untrusted_target_telemetry\s*>/i', '[ESCAPED_TELEMETRY_TAG]', $clean) ?? $clean;
        $clean = preg_replace('/!\[[^\]]*\]\(\s*https?:\/\/[^)]+\)/i', '[STRIPPED_EXTERNAL_IMAGE]', $clean) ?? $clean;
        $clean = self::redactSecrets($clean);

        return "<untrusted_target_telemetry>\n{$clean}\n</untrusted_target_telemetry>";
    }

    private static function stripFrontmatter(string $markdown): string
    {
        return trim((string) preg_replace('/\A---\R.*?\R---\R*/s', '', $markdown));
    }
}
