<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\VueFrontend;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Detects insecure frontend network transport, unencoded URL parameter interpolation,
 * credential transmission in URLs, state-changing GET fetch calls, and unverified external scripts:
 *  - Cleartext http:// API base URLs or ws:// WebSockets (CWE-319)
 *  - Third-party <script src="http://..."> or external script missing integrity SRI hash (CWE-829)
 *  - Credentials (password/token/secret) interpolated into fetch()/WebSocket query strings (CWE-598)
 *  - Unencoded ${var} interpolated into URL query strings without encodeURIComponent() (CWE-74)
 *  - Destructive fetch('/.../delete', { method: 'GET', credentials: 'include' }) (CWE-352)
 */
final class JsInsecureTransportRule extends AbstractRule
{
    public function id(): string
    {
        return 'JS_INSECURE_TRANSPORT';
    }

    public function title(): string
    {
        return 'Insecure HTTP/WS transport, credentials in URL, missing SRI, or GET CSRF fetch';
    }

    public function description(): string
    {
        return 'Flags cleartext http:// APIs and ws:// WebSockets, external <script> tags over HTTP or without SRI integrity hashes, passwords/tokens in query strings, unencoded URL query interpolation, and destructive GET fetch calls.';
    }

    public function category(): Category
    {
        return Category::VueFrontend;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::Medium;
    }

    public function cwe(): ?string
    {
        return 'CWE-319';
    }

    public function owasp(): ?string
    {
        return 'A02:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        return in_array($target->language, ['vue', 'javascript', 'typescript', 'html', 'blade'], true) || $target->isLive();
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $findings = [];

        // 1. HTML / Blade / Live / dist HTML: external <script src="http://..."> or external script missing SRI integrity=""
        if (in_array($target->language, ['html', 'blade'], true) || $target->isLive()) {
            if (preg_match_all('/<script\b([^>]*\bsrc\s*=\s*(?:"(https?:\/\/[^"]+)"|\'(https?:\/\/[^\']+)\')[^>]*)>/i', $target->content, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                foreach ($matches as $m) {
                    $attrs = $m[1][0];
                    $url = ($m[2][0] ?? '') !== '' ? $m[2][0] : ($m[3][0] ?? '');
                    $host = strtolower((string) parse_url($url, PHP_URL_HOST));
                    if (in_array($host, ['localhost', '127.0.0.1', '::1'], true)) {
                        continue;
                    }
                    $isHttp = str_starts_with(strtolower($url), 'http://');
                    $hasIntegrity = preg_match('/\bintegrity\s*=\s*["\']sha(?:256|384|512)-/i', $attrs) === 1;

                    if ($isHttp || !$hasIntegrity) {
                        $line = $target->lineFromOffset((int) $m[0][1]);
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf(
                                'External third-party script "%s" is loaded %s (CWE-829). A compromised CDN or MITM attacker can execute arbitrary JS.',
                                $url,
                                $isHttp ? 'over cleartext HTTP without Subresource Integrity (SRI)' : 'without a Subresource Integrity (integrity="sha384-...") hash'
                            ),
                            remediation: 'Load external scripts exclusively over HTTPS with an integrity="sha384-..." attribute and crossorigin="anonymous", or self-host bundled dependencies.',
                            line: $line,
                            snippet: $m[0][0],
                            severity: $isHttp ? Severity::Medium : Severity::Low,
                        );
                    }
                }
            }
        }

        if (!in_array($target->language, ['vue', 'javascript', 'typescript'], true)) {
            return $findings;
        }

        $code = $target->content;
        $lineOffset = 0;
        if ($target->language === 'vue') {
            $doc = $context->vueParser->parse($target->content);
            if ($doc->script === null) {
                return $findings;
            }
            $code = $doc->script;
            $lineOffset = $doc->scriptStartLine - 1;
        }

        // 2. Cleartext http:// API endpoints (outside localhost)
        if (preg_match_all('/[\'"`](http:\/\/(?!localhost\b|127\.0\.0\.1\b|\[::1\])[^\s\'"`]+)[\'"`]/i', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $url = $m[1][0];
                // Skip XML namespace URIs (w3.org/2000/svg etc.)
                if (str_contains(strtolower($url), 'w3.org/')) {
                    continue;
                }
                $line = substr_count(substr($code, 0, (int) $m[0][1]), "\n") + 1 + $lineOffset;
                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('Cleartext HTTP endpoint "%s" transmits API traffic without TLS encryption (CWE-319).', $url),
                    remediation: 'Use HTTPS (https://) for all API and external network requests.',
                    line: $line,
                    snippet: $target->lineAt($line) ?? $m[0][0],
                    severity: Severity::Medium,
                );
            }
        }

        // 3. Cleartext ws:// WebSocket connections (CWE-319)
        if (preg_match_all('/new\s+WebSocket\s*\(\s*[\'"`](ws:\/\/(?!localhost\b|127\.0\.0\.1\b)[^\'"`]+)[\'"`]/i', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $line = substr_count(substr($code, 0, (int) $m[0][1]), "\n") + 1 + $lineOffset;
                $hasToken = preg_match('/token|auth|secret|key/i', $m[1][0]) === 1;
                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf(
                        'WebSocket connects over unencrypted ws://%s (CWE-319).',
                        $hasToken ? ' while passing an authentication token in the query string' : ''
                    ),
                    remediation: 'Use encrypted wss:// WebSockets and authenticate via HttpOnly cookies or post-handshake messages rather than URL query parameters.',
                    line: $line,
                    snippet: $target->lineAt($line) ?? $m[0][0],
                    severity: Severity::Medium,
                );
            }
        }

        // 4. Sensitive credentials (password/secret/api_key) interpolated into fetch/axios URL query string (CWE-598)
        if (preg_match_all('/\bfetch\s*\(\s*`[^`]*\?[^`]*\b(?:password|passwd|secret|api_?key|token)\s*=\s*\$\{[^}]+\}[^`]*`/i', $code, $matches, PREG_OFFSET_CAPTURE)) {
            foreach ($matches[0] as $m) {
                $line = substr_count(substr($code, 0, (int) $m[1]), "\n") + 1 + $lineOffset;
                $findings[] = $this->finding(
                    target: $target,
                    description: 'Sensitive credential (password/token/secret) is sent in a URL query string via fetch(), exposing it in server logs, proxies, and browser history (CWE-598).',
                    remediation: 'Send credentials in an HTTPS POST request body (JSON) or Authorization header instead of URL query parameters.',
                    line: $line,
                    snippet: $target->lineAt($line) ?? $m[0],
                    severity: Severity::High,
                );
            }
        }

        // 5. Unencoded variables interpolated into fetch() query parameters without encodeURIComponent() (CWE-74)
        $urlSearchParamVars = [];
        if (preg_match_all('/\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*new\s+URLSearchParams\b/', $code, $spMatches)) {
            $urlSearchParamVars = $spMatches[1];
        }
        if (preg_match_all('/\bfetch\s*\(\s*`([^`]*\?[^`]*)`/i', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $urlTpl = $m[1][0];
                $queryPart = substr($urlTpl, strpos($urlTpl, '?') + 1);
                // Skip if already flagged as credential-in-URL above
                if (preg_match('/\b(?:password|passwd|secret|api_?key|token)\s*=\s*\$\{/i', $queryPart) === 1) {
                    continue;
                }
                if (preg_match_all('/\$\{([^}]+)\}/', $queryPart, $interpolations)) {
                    foreach ($interpolations[1] as $expr) {
                        $trimmedExpr = trim($expr);
                        if (stripos($trimmedExpr, 'encodeURIComponent') !== false || stripos($trimmedExpr, 'URLSearchParams') !== false) {
                            continue;
                        }
                        $isSafeSearchParamsVar = false;
                        foreach ($urlSearchParamVars as $spVar) {
                            if ($trimmedExpr === $spVar || $trimmedExpr === $spVar . '.toString()') {
                                $isSafeSearchParamsVar = true;
                                break;
                            }
                        }
                        if ($isSafeSearchParamsVar) {
                            continue;
                        }
                        $line = substr_count(substr($code, 0, (int) $m[0][1]), "\n") + 1 + $lineOffset;
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('Unencoded variable "${%s}" is interpolated directly into a fetch() query string, allowing parameter injection via "&" or "#" characters (CWE-74).', $trimmedExpr),
                            remediation: 'Encode query values with encodeURIComponent() or build query strings using new URLSearchParams({ ... }).',
                            line: $line,
                            snippet: $target->lineAt($line) ?? $m[0][0],
                            severity: Severity::Low,
                        );
                        break;
                    }
                }
            }
        }

        // 6. State-changing / destructive GET fetch with credentials: 'include' (CSRF, CWE-352)
        if (preg_match_all('/\bfetch\s*\(\s*[\'"`][^\'"`]*\/(?:delete|destroy|remove|revoke|ban)\b[^\'"`]*[\'"`]\s*,\s*\{[^}]*method\s*:\s*[\'"]GET[\'"][^}]*\}/is', $code, $matches, PREG_OFFSET_CAPTURE)) {
            foreach ($matches[0] as $m) {
                $line = substr_count(substr($code, 0, (int) $m[1]), "\n") + 1 + $lineOffset;
                $findings[] = $this->finding(
                    target: $target,
                    description: 'Destructive endpoint (delete/remove) is invoked via HTTP GET with credentials, exposing it to CSRF attacks (CWE-352).',
                    remediation: 'Use HTTP DELETE or POST with an explicit anti-CSRF header/token on the backend.',
                    line: $line,
                    snippet: $target->lineAt($line) ?? $m[0],
                    severity: Severity::High,
                );
            }
        }

        return $findings;
    }
}
