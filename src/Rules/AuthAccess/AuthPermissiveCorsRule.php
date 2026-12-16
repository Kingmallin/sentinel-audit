<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\AuthAccess;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class AuthPermissiveCorsRule extends AbstractRule
{
    public function id(): string
    {
        return 'AUTH_PERMISSIVE_CORS';
    }

    public function title(): string
    {
        return 'Overly permissive CORS configuration or dynamic Origin reflection';
    }

    public function description(): string
    {
        return 'Detects wildcard CORS origins ("*"), unanchored allowed_origins_patterns regexes, or dynamic Access-Control-Allow-Origin reflection from request Origin headers.';
    }

    public function category(): Category
    {
        return Category::AuthAccess;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::High;
    }

    public function cwe(): ?string
    {
        return 'CWE-942';
    }

    public function owasp(): ?string
    {
        return 'A05:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        if ($target->isLaravelRuntime() || $target->isLive()) {
            return true;
        }

        if ($target->language !== 'php') {
            return false;
        }

        $path = str_replace('\\', '/', strtolower($target->relativePath));

        return str_ends_with($path, 'config/cors.php')
            || stripos($target->content, 'Access-Control-Allow-Origin') !== false;
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        if ($target->isLive()) {
            return $this->analyzeLiveHeaders($target);
        }

        if ($target->isLaravelRuntime()) {
            return $this->analyzeRuntime($target);
        }

        $path = str_replace('\\', '/', strtolower($target->relativePath));
        if (str_ends_with($path, 'config/cors.php')) {
            return $this->analyzeCorsFile($target);
        }

        return $this->analyzeDynamicCorsReflection($target);
    }

    /**
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeLiveHeaders(ScanTarget $target): array
    {
        $headers = $target->metadata['headers'] ?? [];
        if (!is_array($headers)) {
            return [];
        }

        $acao = trim((string) ($headers['access-control-allow-origin'] ?? ''));
        $acac = strtolower(trim((string) ($headers['access-control-allow-credentials'] ?? '')));

        if ($acao === '*' && $acac === 'true') {
            return [$this->finding(
                target: $target,
                description: 'Live response sends Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true.',
                remediation: 'Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins when credentials are enabled.',
                severity: Severity::Critical,
                snippet: 'Access-Control-Allow-Origin: * / Access-Control-Allow-Credentials: true',
            )];
        }

        if ($acao === '*') {
            return [$this->finding(
                target: $target,
                description: 'Live response allows cross-origin requests from any origin (Access-Control-Allow-Origin: *).',
                remediation: 'Restrict Access-Control-Allow-Origin to trusted frontend origins unless this endpoint is intentionally a public read-only API.',
                severity: Severity::Low,
                snippet: 'Access-Control-Allow-Origin: *',
            )];
        }

        return [];
    }

    /**
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeRuntime(ScanTarget $target): array
    {
        $cors = $target->metadata['config']['cors'] ?? null;
        if (!is_array($cors)) {
            return [];
        }

        $origins = (array) ($cors['allowed_origins'] ?? []);
        $creds = (bool) ($cors['supports_credentials'] ?? false);

        if (in_array('*', $origins, true)) {
            return [$this->finding(
                target: $target,
                description: $creds
                    ? 'Runtime CORS configuration allows wildcard "*" origins with supports_credentials=true.'
                    : 'Runtime CORS configuration allows wildcard "*" origins.',
                remediation: 'Specify explicit allowed frontend origins in config/cors.php instead of ["*"].',
                severity: $creds ? Severity::Critical : Severity::Medium,
            )];
        }

        return [];
    }

    /**
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeCorsFile(ScanTarget $target): array
    {
        $findings = [];
        $supportsCredentials = preg_match('/[\'"]supports_credentials[\'"]\s*=>\s*true\b/i', $target->content) === 1;

        if (preg_match('/[\'"]allowed_origins[\'"]\s*=>\s*\[[^\]]*[\'"]\*[\'"][^\]]*\]/s', $target->content, $originMatch, PREG_OFFSET_CAPTURE) === 1) {
            $line = $target->lineFromOffset((int) $originMatch[0][1]);
            $findings[] = $this->finding(
                target: $target,
                description: $supportsCredentials
                    ? 'config/cors.php allows wildcard origin ("*") together with supports_credentials => true.'
                    : 'config/cors.php uses wildcard allowed_origins => ["*"], permitting any domain to issue cross-origin API calls.',
                remediation: 'Replace ["*"] with an explicit allowlist of trusted frontend origins via env("FRONTEND_URL").',
                line: $line,
                snippet: $target->lineAt($line),
                severity: $supportsCredentials ? Severity::Critical : Severity::Medium,
            );
        }

        // Check allowed_origins_patterns for unanchored regex patterns (e.g. '/example\.com/' matches evil-example.com.attacker.net)
        if (preg_match('/[\'"]allowed_origins_patterns[\'"]\s*=>\s*\[(.*?)\]/s', $target->content, $patBlock, PREG_OFFSET_CAPTURE) === 1) {
            $blockOffset = (int) $patBlock[1][1];
            if (preg_match_all('/[\'"]([^\'"]+)[\'"]/', $patBlock[1][0], $patMatches, PREG_OFFSET_CAPTURE)) {
                foreach ($patMatches[1] as $m) {
                    $regex = trim($m[0]);
                    if ($regex === '') {
                        continue;
                    }
                    // Strip regex delimiters like /.../i
                    $delim = $regex[0];
                    $inner = $regex;
                    if (in_array($delim, ['/', '#', '~'], true) && strrpos($regex, $delim) > 0) {
                        $inner = substr($regex, 1, strrpos($regex, $delim) - 1);
                    }
                    if (!str_starts_with($inner, '^') || !str_ends_with($inner, '$')) {
                        $line = $target->lineFromOffset($blockOffset + (int) $m[1]);
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf(
                                'CORS allowed_origins_patterns entry "%s" is not anchored with both ^ and $%s, allowing attacker domains to match as a substring.',
                                $regex,
                                $supportsCredentials ? ' while supports_credentials => true' : ''
                            ),
                            remediation: 'Anchor origin regex patterns strictly with ^https://...$ (and escape dots) or prefer exact strings in allowed_origins.',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: $supportsCredentials ? Severity::High : Severity::Medium,
                        );
                    }
                }
            }
        }

        return $findings;
    }

    /**
     * Detects PHP/Laravel code reflecting arbitrary request Origin headers into Access-Control-Allow-Origin.
     *
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeDynamicCorsReflection(ScanTarget $target): array
    {
        $findings = [];
        $patterns = [
            '/->header\s*\(\s*[\'"]Access-Control-Allow-Origin[\'"]\s*,\s*(?:\$request->header\s*\(|request\(\)->header\s*\(|\$_SERVER\s*\[\s*[\'"]HTTP_ORIGIN[\'"]\s*\])/i',
            '/header\s*\(\s*[\'"]Access-Control-Allow-Origin:\s*[\'"]\s*\.\s*(?:\$_SERVER\s*\[\s*[\'"]HTTP_ORIGIN[\'"]\s*\]|\$request->header)/i',
        ];

        $hasCreds = preg_match('/Access-Control-Allow-Credentials[\'"]?\s*(?:,|=>|:)\s*[\'"]?true/i', $target->content) === 1;

        foreach ($patterns as $regex) {
            if (preg_match_all($regex, $target->content, $matches, PREG_OFFSET_CAPTURE)) {
                foreach ($matches[0] as $match) {
                    $line = $target->lineFromOffset((int) $match[1]);
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf(
                            'Response reflects the client-supplied Origin header directly into Access-Control-Allow-Origin%s, allowing any website to make credentialed cross-origin requests.',
                            $hasCreds ? ' with Access-Control-Allow-Credentials: true' : ''
                        ),
                        remediation: 'Validate the Origin header against an exact allowlist of trusted origins before setting Access-Control-Allow-Origin.',
                        line: $line,
                        snippet: $target->lineAt($line),
                        severity: $hasCreds ? Severity::Critical : Severity::High,
                    );
                }
            }
        }

        return $findings;
    }
}
