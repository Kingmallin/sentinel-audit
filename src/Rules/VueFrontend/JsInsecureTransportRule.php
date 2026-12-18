<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\VueFrontend;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SplObjectStorage;

/**
 * Detects insecure frontend network transport, unencoded URL parameter interpolation,
 * credential transmission in URLs, state-changing GET fetch calls, and unverified external scripts:
 *  - Cleartext http:// API base URLs or ws:// WebSockets (CWE-319)
 *  - Laravel Echo / Pusher enabledTransports allowing plaintext 'ws' without forceTLS: true (CWE-319)
 *  - Third-party <script src="http://..."> or external script missing integrity SRI hash (CWE-829)
 *  - Third-party external CDN stylesheet <link> missing integrity SRI hash (CWE-353)
 *  - Credentials (password/token/secret) interpolated into fetch()/WebSocket query strings (CWE-598)
 *  - Unencoded ${var} interpolated into URL query strings without encodeURIComponent() (CWE-74)
 *  - Destructive fetch('/.../delete', { method: 'GET', credentials: 'include' }) (CWE-352)
 */
final class JsInsecureTransportRule extends AbstractRule
{
    /** @var list<string> Dynamic SaaS/PCI/analytics/captcha hosts where vendor forbids SRI */
    private const SRI_ALLOWLIST_HOSTS = [
        'js.stripe.com',
        'cdn.usefathom.com',
        'googletagmanager.com',
        'www.googletagmanager.com',
        'google-analytics.com',
        'www.google-analytics.com',
        'challenges.cloudflare.com',
        'js.hcaptcha.com',
        'plausible.io',
        'js.braintreegateway.com',
        'checkout.razorpay.com',
        'cdn.paddle.com',
    ];

    /** @var list<string> Dynamic SaaS/PCI/captcha host+path prefixes where vendor forbids SRI */
    private const SRI_ALLOWLIST_HOST_PATHS = [
        'paypal.com/sdk/js',
        'www.paypal.com/sdk/js',
        'www.google.com/recaptcha',
        'google.com/recaptcha',
    ];

    /** @var list<string> Dynamic browser-sniffed font CSS hosts where static SRI intentionally cannot be used */
    private const STYLESHEET_SRI_ALLOWLIST_HOSTS = [
        'fonts.googleapis.com',
        'use.typekit.net',
        'p.typekit.net',
        'fonts.bunny.net',
        'api.fontshare.com',
        'fonts.cdnfonts.com',
        'cloud.typography.com',
        'fast.fonts.net',
    ];

    /** @var SplObjectStorage<ScanContext, array<string, true>>|null */
    private ?SplObjectStorage $seenSriByContext = null;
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
        return 'Flags cleartext http:// APIs and ws:// WebSockets, external <script> and CDN stylesheet <link> tags over HTTP or without SRI integrity hashes, passwords/tokens in query strings, unencoded URL query interpolation, and destructive GET fetch calls.';
    }

    public function category(): Category
    {
        return Category::vueFrontend();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::medium();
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
        if (in_array($target->language, ['vue', 'javascript', 'typescript', 'html', 'blade'], true) || $target->isLive()) {
            return true;
        }

        return $target->language === 'php'
            && (stripos($target->content, '<script') !== false || stripos($target->content, '<link') !== false);
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        if (
            in_array($target->language, ['javascript', 'typescript'], true)
            && $this->isKnownVendorLibrary($target->relativePath)
        ) {
            return [];
        }

        $findings = [];

        // 1. HTML / Blade / Live / dist HTML: external <script src="http://..."> or external script missing SRI integrity=""
        if (in_array($target->language, ['html', 'blade'], true) || $target->isLive()) {
            if ($this->seenSriByContext === null) {
                $this->seenSriByContext = new SplObjectStorage();
            }
            $seenSri = isset($this->seenSriByContext[$context]) ? $this->seenSriByContext[$context] : [];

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

                    if (!$isHttp && !$hasIntegrity) {
                        if ($this->isSriAllowlistedUrl($url, $host)) {
                            continue;
                        }
                        $urlKey = strtolower(trim($url));
                        if (isset($seenSri[$urlKey])) {
                            continue;
                        }
                        $seenSri[$urlKey] = true;
                        $this->seenSriByContext[$context] = $seenSri;
                    }

                    if ($isHttp || !$hasIntegrity) {
                        $line = $target->lineFromOffset((int) $m[0][1]);
                        $findings[] = $this->finding(
                            $target,
                            sprintf(
                                'External third-party script "%s" is loaded %s (CWE-829). A compromised CDN or MITM attacker can execute arbitrary JS.',
                                $url,
                                $isHttp ? 'over cleartext HTTP without Subresource Integrity (SRI)' : 'without a Subresource Integrity (integrity="sha384-...") hash'
                            ),
                            'Load external scripts exclusively over HTTPS with an integrity="sha384-..." attribute and crossorigin="anonymous", or self-host bundled dependencies.',
                            $line,
                            $m[0][0],
                            $isHttp ? Severity::medium() : Severity::low(),
                        );
                    }
                }
            }
        }

        // 1b. HTML / Blade / PHP template / Live: external third-party <link rel="stylesheet"> missing SRI integrity="" (CWE-353)
        if (
            (in_array($target->language, ['html', 'blade', 'php'], true) || $target->isLive())
            && stripos($target->content, '<link') !== false
        ) {
            if ($this->seenSriByContext === null) {
                $this->seenSriByContext = new SplObjectStorage();
            }
            $seenSri = isset($this->seenSriByContext[$context]) ? $this->seenSriByContext[$context] : [];
            $pageHost = $target->isLive() ? strtolower((string) parse_url($target->identifier, PHP_URL_HOST)) : '';
            $markup = $this->stripMarkupCommentsPreservingOffsets(
                $target->content,
                in_array($target->language, ['php', 'blade'], true),
                $target->language === 'blade'
            );

            if (preg_match_all('/<link\b((?:"[^"]*+"|\'[^\']*+\'|[^>"\']++)*+)>/is', $markup, $linkMatches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                foreach ($linkMatches as $m) {
                    $attrs = $m[1][0];

                    // Must explicitly carry rel="stylesheet" (or multi-token rel containing "stylesheet")
                    if (preg_match('/(?:^|\s)rel\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'=<>`\/]+))/i', $attrs, $relMatch) !== 1) {
                        continue;
                    }
                    $relRaw = $relMatch[1] !== '' ? $relMatch[1] : (($relMatch[2] ?? '') !== '' ? $relMatch[2] : ($relMatch[3] ?? ''));
                    $relTokens = preg_split('/\s+/', strtolower(trim($relRaw))) ?: [];
                    if (!in_array('stylesheet', $relTokens, true)) {
                        continue;
                    }

                    // Extract href="..." / href='...' / href=...
                    if (preg_match('/(?:^|\s)href\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'=<>`]+))/i', $attrs, $hrefMatch) !== 1) {
                        continue;
                    }
                    $url = trim(
                        $hrefMatch[1] !== ''
                            ? $hrefMatch[1]
                            : (($hrefMatch[2] ?? '') !== '' ? $hrefMatch[2] : rtrim($hrefMatch[3] ?? '', '/'))
                    );

                    // Only inspect external URLs (https://, http://, or protocol-relative //cdn...)
                    if (preg_match('/^(?:https?:)?\/\/[^\/\s].*$/i', $url) !== 1) {
                        continue;
                    }

                    $isProtocolRelative = str_starts_with($url, '//');
                    $urlForParse = $isProtocolRelative ? ('https:' . $url) : $url;
                    $host = strtolower((string) parse_url($urlForParse, PHP_URL_HOST));
                    if ($host === '' || in_array($host, ['localhost', '127.0.0.1', '::1'], true)) {
                        continue;
                    }

                    $isHttp = str_starts_with(strtolower($url), 'http://');
                    if ($target->isLive() && !$isHttp && $pageHost !== '' && $host === $pageHost) {
                        continue;
                    }

                    $hasIntegrity = preg_match('/(?:^|\s)integrity\s*=\s*(?:"\s*sha(?:256|384|512)-[^\s"]+|\'\s*sha(?:256|384|512)-[^\s\']+)/i', $attrs) === 1;

                    if (!$isHttp && !$hasIntegrity) {
                        if ($this->isStylesheetSriAllowlistedUrl($urlForParse, $host)) {
                            continue;
                        }
                        $urlKey = 'link:' . strtolower(trim($url));
                        if (isset($seenSri[$urlKey])) {
                            continue;
                        }
                        $seenSri[$urlKey] = true;
                        $this->seenSriByContext[$context] = $seenSri;
                    }

                    if ($isHttp || !$hasIntegrity) {
                        $line = $target->lineFromOffset((int) $m[0][1]);
                        if ($isHttp && !$hasIntegrity) {
                            $detail = 'over cleartext HTTP without Subresource Integrity (SRI)';
                        } elseif ($isHttp) {
                            $detail = 'over cleartext HTTP';
                        } else {
                            $detail = 'without a Subresource Integrity (integrity="sha384-...") hash';
                        }

                        $findings[] = $this->finding(
                            $target,
                            sprintf(
                                'External third-party stylesheet "%s" is loaded %s (CWE-353). A compromised CDN or MITM attacker can inject malicious CSS.',
                                $url,
                                $detail
                            ),
                            'Load external stylesheets exclusively over HTTPS with an integrity="sha384-..." attribute and crossorigin="anonymous", or self-host bundled CSS assets.',
                            $line,
                            $m[0][0],
                            $isHttp ? Severity::medium() : Severity::low(),
                            null,
                            [],
                            'CWE-353'
                        );
                    }
                }
            }
        }

        $blocks = $this->extractScriptBlocks($target, $context);
        if ($blocks === []) {
            return $findings;
        }

        foreach ($blocks as [$code, $lineOffset]) {
            $findings = array_merge($findings, $this->analyzeScriptBlock($code, $lineOffset, $target));
        }

        return $findings;
    }

    /**
     * @return list<array{0: string, 1: int}>
     */
    private function extractScriptBlocks(ScanTarget $target, ScanContext $context): array
    {
        if ($target->language === 'vue') {
            $doc = $context->vueParser->parse($target->content);

            return $doc->script !== null ? [[$doc->script, $doc->scriptStartLine - 1]] : [];
        }

        if (in_array($target->language, ['javascript', 'typescript'], true)) {
            return [[$target->content, 0]];
        }

        if (!in_array($target->language, ['html', 'blade', 'php'], true) && !$target->isLive()) {
            return [];
        }

        $blocks = [];
        if (preg_match_all('/<script\b([^>]*)>(.*?)<\/script>/is', $target->content, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $match) {
                $attrs = $match[1][0];
                $body = $match[2][0];
                if (trim($body) === '') {
                    continue;
                }
                // Skip non-JS data/template script blocks (e.g. application/ld+json, application/json)
                if (
                    preg_match('/\btype\s*=\s*[\'"]([^\'"]+)[\'"]/i', $attrs, $tm) === 1
                    && !in_array(strtolower(trim($tm[1])), ['text/javascript', 'application/javascript', 'module', 'text/ecmascript', 'application/ecmascript'], true)
                ) {
                    continue;
                }
                $lineOffset = substr_count(substr($target->content, 0, (int) $match[2][1]), "\n");
                $blocks[] = [$body, $lineOffset];
            }
        }

        return $blocks;
    }

    /**
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeScriptBlock(string $code, int $lineOffset, ScanTarget $target): array
    {
        $findings = [];

        // 2. Cleartext http:// API endpoints (outside localhost)
        if (preg_match_all('/[\'"`](http:\/\/(?!localhost\b|127\.0\.0\.1\b|\[::1\])[^\s\'"`]+)[\'"`]/i', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $url = $m[1][0];
                $offset = (int) $m[0][1];
                $before = substr($code, max(0, $offset - 250), min($offset, 250));
                if ($this->isXmlNamespaceUri($url, $before)) {
                    continue;
                }
                $line = substr_count(substr($code, 0, $offset), "\n") + 1 + $lineOffset;
                $findings[] = $this->finding(
                    $target,
                    sprintf('Cleartext HTTP endpoint "%s" transmits API traffic without TLS encryption (CWE-319).', $url),
                    'Use HTTPS (https://) for all API and external network requests.',
                    $line,
                    $target->lineAt($line) ?? $m[0][0],
                    Severity::medium(),
                );
            }
        }

        // 3. Cleartext ws:// WebSocket connections (CWE-319)
        if (preg_match_all('/new\s+WebSocket\s*\(\s*[\'"`](ws:\/\/(?:(?!localhost\b|127\.0\.0\.1\b|\[::1\])[^\'"`]+|(?=\s*[\'"`]\s*\+)))[\'"`]/i', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $line = substr_count(substr($code, 0, (int) $m[0][1]), "\n") + 1 + $lineOffset;
                $hasToken = preg_match('/token|auth|secret|key/i', $m[1][0]) === 1;
                $findings[] = $this->finding(
                    $target,
                    sprintf(
                        'WebSocket connects over unencrypted ws://%s (CWE-319).',
                        $hasToken ? ' while passing an authentication token in the query string' : ''
                    ),
                    'Use encrypted wss:// WebSockets and authenticate via HttpOnly cookies or post-handshake messages rather than URL query parameters.',
                    $line,
                    $target->lineAt($line) ?? $m[0][0],
                    Severity::medium(),
                );
            }
        }

        // 3b. Laravel Echo / Reverb / Pusher enabledTransports allowing plaintext 'ws' without forceTLS: true (CWE-319)
        if (stripos($code, 'enabledTransports') !== false) {
            $strippedCode = $this->stripJsCommentsPreservingOffsets($code);
            if (
                preg_match('/\b(?:new\s+Echo|laravel-echo|broadcaster|wsHost|wsPort|forceTLS|Pusher)\b/i', $strippedCode) === 1
                && preg_match_all('/\benabledTransports\s*:\s*\[([^\]]*)\]/i', $strippedCode, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)
            ) {
                foreach ($matches as $m) {
                    $transports = $m[1][0];
                    if (preg_match('/[\'"]ws[\'"]/i', $transports) !== 1) {
                        continue;
                    }
                    $offset = (int) $m[0][1];
                    $configBlock = $this->extractEnclosingBraceBlock($strippedCode, $offset);
                    if (preg_match('/\bforceTLS\s*:\s*true\s*(?:,|\}|\/\/|\/\*|\r|\n|$)/i', $configBlock) === 1) {
                        continue;
                    }
                    $line = substr_count(substr($strippedCode, 0, $offset), "\n") + 1 + $lineOffset;
                    $findings[] = $this->finding(
                        $target,
                        'Laravel Echo / WebSocket configuration allows plaintext "ws" transport in enabledTransports without unconditionally enforcing forceTLS: true, enabling cleartext WebSocket downgrade (CWE-319).',
                        'Enforce TLS unconditionally with forceTLS: true and restrict enabledTransports to ["wss"] in production.',
                        $line,
                        $target->lineAt($line) ?? $m[0][0],
                        Severity::medium(),
                    );
                }
            }
        }

        // 4. Sensitive credentials (password/secret/api_key) interpolated into fetch/axios URL query string (CWE-598)
        if (preg_match_all('/\bfetch\s*\(\s*`[^`]*\?[^`]*\b(?:password|passwd|secret|api_?key|token)\s*=\s*\$\{[^}]+\}[^`]*`/i', $code, $matches, PREG_OFFSET_CAPTURE)) {
            foreach ($matches[0] as $m) {
                $line = substr_count(substr($code, 0, (int) $m[1]), "\n") + 1 + $lineOffset;
                $findings[] = $this->finding(
                    $target,
                    'Sensitive credential (password/token/secret) is sent in a URL query string via fetch(), exposing it in server logs, proxies, and browser history (CWE-598).',
                    'Send credentials in an HTTPS POST request body (JSON) or Authorization header instead of URL query parameters.',
                    $line,
                    $target->lineAt($line) ?? $m[0],
                    Severity::high(),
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
                            $target,
                            sprintf('Unencoded variable "${%s}" is interpolated directly into a fetch() query string, allowing parameter injection via "&" or "#" characters (CWE-74).', $trimmedExpr),
                            'Encode query values with encodeURIComponent() or build query strings using new URLSearchParams({ ... }).',
                            $line,
                            $target->lineAt($line) ?? $m[0][0],
                            Severity::low(),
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
                    $target,
                    'Destructive endpoint (delete/remove) is invoked via HTTP GET with credentials, exposing it to CSRF attacks (CWE-352).',
                    'Use HTTP DELETE or POST with an explicit anti-CSRF header/token on the backend.',
                    $line,
                    $target->lineAt($line) ?? $m[0],
                    Severity::high(),
                );
            }
        }

        return $findings;
    }

    private function isSriAllowlistedUrl(string $url, string $host): bool
    {
        if (in_array($host, self::SRI_ALLOWLIST_HOSTS, true)) {
            return true;
        }

        $path = strtolower((string) parse_url($url, PHP_URL_PATH));
        $hostAndPath = $host . $path;
        foreach (self::SRI_ALLOWLIST_HOST_PATHS as $prefix) {
            if ($hostAndPath === $prefix || str_starts_with($hostAndPath, $prefix . '/') || str_starts_with($hostAndPath, $prefix)) {
                return true;
            }
        }

        return false;
    }

    private function isStylesheetSriAllowlistedUrl(string $url, string $host): bool
    {
        if (in_array($host, self::STYLESHEET_SRI_ALLOWLIST_HOSTS, true)) {
            return true;
        }

        return $this->isSriAllowlistedUrl($url, $host);
    }

    private function stripMarkupCommentsPreservingOffsets(
        string $markup,
        bool $includePhpComments = false,
        bool $includeBladePhpDirective = false
    ): string {
        $working = $includePhpComments
            ? $this->maskPhpCommentsPreservingOffsets($markup, $includeBladePhpDirective)
            : $markup;

        $result = preg_replace_callback(
            '/<!--.*?-->|\{\{--.*?--\}\}/s',
            static function (array $m): string {
                return (string) preg_replace('/[^\r\n]/', ' ', $m[0]);
            },
            $working
        );

        return $result ?? $working;
    }

    /**
     * Masks PHP comments (`// ...`, `# ...`, `/* ... * /`, `/** ... * /`) inside `<?php ... ?>`,
     * `<?= ... ?>`, and Blade `@php ... @endphp` blocks while preserving byte offsets, newlines,
     * quoted strings, heredocs/nowdocs, and HTML attributes (including `https://` URLs).
     */
    private function maskPhpCommentsPreservingOffsets(string $markup, bool $includeBladePhpDirective): string
    {
        if (stripos($markup, '<?') === false && (!$includeBladePhpDirective || stripos($markup, '@php') === false)) {
            return $markup;
        }

        $len = strlen($markup);
        $out = $markup;
        $i = 0;

        while ($i < $len) {
            $phpBlock = $this->findNextPhpBlockStart($markup, $i, $len, $includeBladePhpDirective);
            if ($phpBlock === null) {
                break;
            }

            $i = $phpBlock['contentStart'];
            $endMarker = $phpBlock['endMarker'];
            $endMarkerLen = strlen($endMarker);
            $scanMask = $endMarker === '?>' ? "'\"</#?" : "'\"</#@";

            while ($i < $len) {
                $i += strcspn($markup, $scanMask, $i);
                if ($i >= $len) {
                    break;
                }

                $ch = $markup[$i];

                // Block end marker (PHP close tag or `@endphp`)
                if ($endMarker === '?>' && $ch === '?' && $i + 1 < $len && $markup[$i + 1] === '>') {
                    $i += 2;
                    break;
                }
                if (
                    $endMarker === '@endphp'
                    && $ch === '@'
                    && strncasecmp(substr($markup, $i, $endMarkerLen), '@endphp', $endMarkerLen) === 0
                    && ($i + $endMarkerLen >= $len || (!ctype_alnum($markup[$i + $endMarkerLen]) && $markup[$i + $endMarkerLen] !== '_'))
                ) {
                    $i += $endMarkerLen;
                    break;
                }

                // Single-quoted PHP string (leave contents untouched, including `https://`)
                if ($ch === "'") {
                    $i++;
                    while ($i < $len) {
                        $i += strcspn($markup, "\\'", $i);
                        if ($i >= $len) {
                            break;
                        }
                        if ($markup[$i] === '\\') {
                            $i += 2;
                            continue;
                        }
                        $i++;
                        break;
                    }
                    continue;
                }

                // Double-quoted PHP string (leave contents untouched, including `https://`)
                if ($ch === '"') {
                    $i++;
                    while ($i < $len) {
                        $i += strcspn($markup, '\\"', $i);
                        if ($i >= $len) {
                            break;
                        }
                        if ($markup[$i] === '\\') {
                            $i += 2;
                            continue;
                        }
                        $i++;
                        break;
                    }
                    continue;
                }

                // Heredoc / Nowdoc (leave contents untouched)
                if (
                    $ch === '<'
                    && $i + 3 < $len
                    && $markup[$i + 1] === '<'
                    && $markup[$i + 2] === '<'
                    && preg_match('/^<<<[ \t]*([\'"]?)([a-zA-Z_][a-zA-Z0-9_]*+)\1[ \t]*\r?\n/', substr($markup, $i, 128), $hm) === 1
                ) {
                    $label = $hm[2];
                    $i += strlen($hm[0]);
                    if (preg_match('/^[ \t]*' . preg_quote($label, '/') . '(?![a-zA-Z0-9_])/m', $markup, $em, PREG_OFFSET_CAPTURE, $i) === 1) {
                        $i = (int) $em[0][1] + strlen($em[0][0]);
                    } else {
                        $i = $len;
                    }
                    continue;
                }

                // Block / docblock comment: /* ... */
                if ($ch === '/' && $i + 1 < $len && $markup[$i + 1] === '*') {
                    $start = $i;
                    $closePos = strpos($markup, '*/', $i + 2);
                    $end = $closePos === false ? $len : $closePos + 2;
                    for ($k = $start; $k < $end; $k++) {
                        if ($out[$k] !== "\n" && $out[$k] !== "\r") {
                            $out[$k] = ' ';
                        }
                    }
                    $i = $end;
                    continue;
                }

                // Single-line comment: // ... or # ... (skip PHP 8 #[Attribute])
                if (
                    ($ch === '/' && $i + 1 < $len && $markup[$i + 1] === '/')
                    || ($ch === '#' && ($i + 1 >= $len || $markup[$i + 1] !== '['))
                ) {
                    $start = $i;
                    $nlPos = strpos($markup, "\n", $i);
                    $end = $nlPos === false ? $len : $nlPos;
                    if ($endMarker === '?>') {
                        $tagClose = strpos($markup, '?>', $i);
                        if ($tagClose !== false && $tagClose < $end) {
                            $end = $tagClose;
                        }
                    } else {
                        $dirClose = stripos($markup, '@endphp', $i);
                        if ($dirClose !== false && $dirClose < $end) {
                            $end = $dirClose;
                        }
                    }
                    for ($k = $start; $k < $end; $k++) {
                        if ($out[$k] !== "\r" && $out[$k] !== "\n") {
                            $out[$k] = ' ';
                        }
                    }
                    $i = $end;
                    continue;
                }

                $i++;
            }
        }

        return $out;
    }

    /**
     * @return array{contentStart: int, endMarker: string}|null
     */
    private function findNextPhpBlockStart(string $markup, int $from, int $len, bool $includeBladePhpDirective): ?array
    {
        $bestPos = null;
        $bestContentStart = 0;
        $bestEndMarker = '?>';

        $search = $from;
        while ($search < $len) {
            $pos = strpos($markup, '<?', $search);
            if ($pos === false) {
                break;
            }
            if ($pos + 2 < $len && $markup[$pos + 2] === '=') {
                $bestPos = $pos;
                $bestContentStart = $pos + 3;
                $bestEndMarker = '?>';
                break;
            }
            if (
                $pos + 5 <= $len
                && strncasecmp(substr($markup, $pos, 5), '<?php', 5) === 0
                && ($pos + 5 === $len || strpos(" \t\r\n", $markup[$pos + 5]) !== false)
            ) {
                $bestPos = $pos;
                $bestContentStart = $pos + 5;
                $bestEndMarker = '?>';
                break;
            }
            $search = $pos + 2;
        }

        if ($includeBladePhpDirective) {
            $search = $from;
            while ($search < $len) {
                $pos = stripos($markup, '@php', $search);
                if ($pos === false || ($bestPos !== null && $pos >= $bestPos)) {
                    break;
                }
                $after = $pos + 4;
                $prevOk = $pos === 0 || (!ctype_alnum($markup[$pos - 1]) && $markup[$pos - 1] !== '_' && $markup[$pos - 1] !== '@');
                $nextOk = $after < $len && strpos(" \t\r\n", $markup[$after]) !== false;
                if ($prevOk && $nextOk) {
                    $bestPos = $pos;
                    $bestContentStart = $after;
                    $bestEndMarker = '@endphp';
                    break;
                }
                $search = $after;
            }
        }

        if ($bestPos === null) {
            return null;
        }

        return [
            'contentStart' => $bestContentStart,
            'endMarker' => $bestEndMarker,
        ];
    }

    private function isXmlNamespaceUri(string $url, string $beforeContext): bool
    {
        $lowerUrl = strtolower($url);
        if (
            str_contains($lowerUrl, 'w3.org/')
            || str_contains($lowerUrl, 'gionkunz.github.com/chartist-js/')
            || str_contains($lowerUrl, 'gionkunz.github.io/chartist-js/')
            || str_contains($lowerUrl, 'schemas.xmlsoap.org/')
            || str_contains($lowerUrl, 'schemas.openxmlformats.org/')
            || str_contains($lowerUrl, 'purl.org/dc/')
            || str_contains($lowerUrl, 'ns.adobe.com/')
        ) {
            return true;
        }

        if (
            preg_match('/\bxmlns(?::[\w-]+)?\s*[:=]\s*$/i', $beforeContext) === 1
            || preg_match('/\bnamespaces\s*[:=]\s*\{[^}]*$/i', $beforeContext) === 1
            || preg_match('/\b(?:createElementNS|setAttributeNS|getElementsByTagNameNS)\s*\(\s*$/i', $beforeContext) === 1
        ) {
            return true;
        }

        return false;
    }

    private function isKnownVendorLibrary(string $relativePath): bool
    {
        $path = strtolower(str_replace('\\', '/', $relativePath));
        $base = basename($path);

        if (preg_match('#(?:^|/)(?:assets/js/(?:plugins|core)|public/vendor)/#i', $path) === 1) {
            return true;
        }

        return preg_match('/^(?:chartist|sweetalert2?|jquery|bootstrap|popper|datatables|moment|material-dashboard)(?:[._-].*)?\.min\.js$/i', $base) === 1;
    }

    private function extractEnclosingBraceBlock(string $code, int $offset): string
    {
        $start = max(0, $offset - 600);
        $depth = 0;
        for ($i = $offset; $i >= $start; $i--) {
            $ch = $code[$i];
            if ($ch === '}') {
                $depth++;
            } elseif ($ch === '{') {
                if ($depth === 0) {
                    $start = $i;
                    break;
                }
                $depth--;
            }
        }

        $len = strlen($code);
        $endLimit = min($len, $offset + 600);
        $end = $endLimit;
        $depth = 0;
        for ($i = $offset; $i < $endLimit; $i++) {
            $ch = $code[$i];
            if ($ch === '{') {
                $depth++;
            } elseif ($ch === '}') {
                if ($depth === 0) {
                    $end = $i + 1;
                    break;
                }
                $depth--;
            }
        }

        return substr($code, $start, $end - $start);
    }

    private function stripJsCommentsPreservingOffsets(string $code): string
    {
        $result = preg_replace_callback(
            '/(\'[^\'\\\\]*+(?:\\\\.[^\'\\\\]*+)*+\'|"[^"\\\\]*+(?:\\\\.[^"\\\\]*+)*+"|`[^`\\\\]*+(?:\\\\.[^`\\\\]*+)*+`)|(\/\/[^\r\n]*|\/\*.*?\*\/)/s',
            static function (array $m): string {
                if (isset($m[2]) && $m[2] !== '') {
                    return (string) preg_replace('/[^\r\n]/', ' ', $m[2]);
                }

                return $m[0];
            },
            $code
        );

        if ($result !== null) {
            return $result;
        }

        return (string) preg_replace_callback(
            '/^[ \t]*\/\/[^\r\n]*|\/\*.*?\*\//ms',
            static fn (array $m): string => (string) preg_replace('/[^\r\n]/', ' ', $m[0]),
            $code
        );
    }
}
