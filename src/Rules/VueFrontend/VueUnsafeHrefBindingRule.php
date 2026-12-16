<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\VueFrontend;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class VueUnsafeHrefBindingRule extends AbstractRule
{
    public function id(): string
    {
        return 'VUE_UNSAFE_HREF_BINDING';
    }

    public function title(): string
    {
        return 'Unsafe dynamic URL binding (:href / :src), weak URL filter, or client-side open redirect';
    }

    public function description(): string
    {
        return 'Detects dynamic Vue :href / <iframe :src> bindings without protocol allowlisting, bypassable startsWith("javascript:") filters, target="_blank" rel="opener", and open redirects via location.href/assign.';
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
        return 'CWE-79';
    }

    public function owasp(): ?string
    {
        return 'A03:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        return in_array($target->language, ['vue', 'javascript', 'typescript'], true);
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        if ($target->type === \SentinelAudit\Core\TargetType::CompiledAsset && $this->looksMinified($target)) {
            return [];
        }

        $findings = [];
        $script = $target->content;
        $scriptOffset = 0;

        if ($target->language === 'vue') {
            $doc = $context->vueParser->parse($target->content);
            $script = $doc->script ?? '';
            $scriptOffset = $doc->scriptStartLine - 1;

            if ($doc->template !== null) {
                $offset = $doc->templateStartLine - 1;

                // 1. Dynamic :href="..." or v-bind:href="..."
                if (preg_match_all('/(?:v-bind:|:)href\s*=\s*"([^"]+)"/i', $doc->template, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                    foreach ($matches as $match) {
                        $expr = trim($match[1][0]);
                        // Skip static string literals or router-link/safe URL allowlister unless script uses weak denylist
                        if (preg_match('/^[\'"]/', $expr) === 1) {
                            continue;
                        }
                        if (preg_match('/^(?:safeUrl|sanitizeUrl|validateUrl)\s*\(/i', $expr) === 1 && !$this->hasWeakJsUrlDenylist($script)) {
                            continue;
                        }
                        $line = substr_count(substr($doc->template, 0, (int) $match[0][1]), "\n") + 1 + $offset;
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('Dynamic :href="%s" lacks strict protocol allowlisting (allows "javascript:" XSS if user-influenced).', $expr),
                            remediation: 'Validate bound URLs with new URL(value, window.location.origin) and enforce parsed.protocol === "https:" || parsed.protocol === "http:".',
                            line: $line,
                            snippet: $target->lineAt($line) ?? $match[0][0],
                            severity: Severity::Medium,
                        );
                    }
                }

                // 2. Dynamic <iframe :src="...">
                if (preg_match_all('/<iframe\b[^>]*(?:v-bind:|:)src\s*=\s*"([^"]+)"/i', $doc->template, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                    foreach ($matches as $match) {
                        $expr = trim($match[1][0]);
                        if (preg_match('/^(?:safeUrl|sanitizeUrl|validateUrl)\s*\(/i', $expr) === 1 && !$this->hasWeakJsUrlDenylist($script)) {
                            continue;
                        }
                        $line = substr_count(substr($doc->template, 0, (int) $match[0][1]), "\n") + 1 + $offset;
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('Dynamic <iframe :src="%s"> loads a user-controlled URL/javascript: URI into an iframe (XSS / phishing risk).', $expr),
                            remediation: 'Restrict iframe src strictly to an allowlist of trusted HTTPS origins and add a restrictive sandbox attribute.',
                            line: $line,
                            snippet: $target->lineAt($line) ?? $match[0][0],
                            severity: Severity::High,
                        );
                    }
                }

                // 3. Explicit rel="opener" on target="_blank" links
                if (preg_match_all('/<a\b[^>]*target\s*=\s*["\']_blank["\'][^>]*rel\s*=\s*["\'][^"\']*\bopener\b[^"\']*["\']/i', $doc->template, $matches, PREG_OFFSET_CAPTURE)) {
                    foreach ($matches[0] as $m) {
                        $line = substr_count(substr($doc->template, 0, (int) $m[1]), "\n") + 1 + $offset;
                        $findings[] = $this->finding(
                            target: $target,
                            description: 'Link opens in a new tab with rel="opener", exposing window.opener to reverse tabnabbing.',
                            remediation: 'Use rel="noopener noreferrer" on external target="_blank" links.',
                            line: $line,
                            snippet: $target->lineAt($line) ?? $m[0],
                            severity: Severity::Low,
                        );
                    }
                }
            }
        }

        if ($script === '') {
            return $findings;
        }

        // 4. Weak JS URL denylist (e.g. raw.startsWith('javascript:') — bypassed by 'JavaScript:' or '  javascript:')
        if (preg_match('/\.startsWith\s*\(\s*[\'"]javascript:/i', $script, $m, PREG_OFFSET_CAPTURE) === 1) {
            $line = substr_count(substr($script, 0, (int) $m[0][1]), "\n") + 1 + $scriptOffset;
            $findings[] = $this->finding(
                target: $target,
                description: 'URL validation uses a case-sensitive/whitespace-sensitive startsWith("javascript:") denylist, easily bypassed via "JavaScript:" or leading spaces.',
                remediation: 'Parse URLs with new URL(raw, window.location.origin) and enforce an explicit protocol allowlist (https: / http:).',
                line: $line,
                snippet: $target->lineAt($line) ?? $m[0][0],
                severity: Severity::Medium,
            );
        }

        // 5. Client-side open redirect: (window.)location(.href|.assign|.replace), aliased location, or window.open()
        $jsInfo = $context->jsAnalyzer->analyze($script, $scriptOffset);
        $taintedVars = array_values(array_unique(array_merge($this->findTaintedJsVars($script), array_keys($jsInfo['taintedVars']))));

        $locationReceivers = ['(?:window\.)?location'];
        foreach ($jsInfo['aliases'] as $alias => $canonical) {
            if ($canonical === 'location') {
                $locationReceivers[] = preg_quote($alias, '/');
            }
        }
        $locPattern = '/(?:(?:' . implode('|', $locationReceivers) . ')(?:\.href\s*=|\.(?:assign|replace)\s*\()|window\.open\s*\()\s*([^;\n)]+)/i';

        if (preg_match_all($locPattern, $script, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $match) {
                $rhs = trim($match[1][0]);
                $offset = (int) $match[0][1];
                $line = substr_count(substr($script, 0, $offset), "\n") + 1 + $scriptOffset;
                $fullLine = (string) ($target->lineAt($line) ?? $match[0][0]);

                // Skip safely validated relative paths that check BOTH startsWith('/') AND !startsWith('//')
                $guardWindow = substr($script, max(0, $offset - 220), 320);
                $hasSafeRelativeGuard = preg_match('#startsWith\s*\(\s*[\'"]/[\'"]\s*\)#', $guardWindow) === 1
                    && preg_match('#!\s*[\w.]+\.startsWith\s*\(\s*[\'"]//[\'"]\s*\)|/\^/\(\?!/#', $guardWindow) === 1;
                if ($hasSafeRelativeGuard) {
                    continue;
                }

                // Skip pure static literal paths like location.href = '/login'
                if (preg_match('/^[\'"](?:\/(?!\/)[^\'"]*|https:\/\/[^\'"]*)[\'"]$/', $rhs) === 1) {
                    continue;
                }

                $isAliasedLocation = preg_match('/^(?:window\.)?location\b|^window\.open\b/i', $match[0][0]) !== 1;
                $isDirectTainted = preg_match('/query|params|searchParams|redirect|next|returnUrl|target|url|dest|location\.hash|location\.search|event\.data|props\./i', $rhs) === 1;
                $isTaintedVar = false;
                foreach ($taintedVars as $var) {
                    if (preg_match('/\b' . preg_quote($var, '/') . '\b/', $rhs) === 1) {
                        $isTaintedVar = true;
                        break;
                    }
                }

                if ($isDirectTainted || $isTaintedVar || $isAliasedLocation) {
                    $findings[] = $this->finding(
                        target: $target,
                        description: 'Client-side navigation assigns user-controlled URL/message input to location/window.open (open redirect & javascript: / protocol-relative "//evil.com" XSS risk).',
                        remediation: 'Verify destinations via new URL(target, window.location.origin) and restrict to same-origin (or require startsWith("/") && !startsWith("//")).',
                        line: $line,
                        snippet: $fullLine,
                        severity: Severity::Medium,
                    );
                }
            }
        }

        // 6. Standalone protocol-relative redirect guard: x.startsWith('/') without !x.startsWith('//') (allows "//evil.com")
        if (preg_match_all('/\b([a-zA-Z_$][\w$.]*)\.startsWith\s*\(\s*[\'"]\/[\'"]\s*\)/', $script, $relMatches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($relMatches as $rm) {
                $offset = (int) $rm[0][1];
                $line = substr_count(substr($script, 0, $offset), "\n") + 1 + $scriptOffset;
                $window = substr($script, max(0, $offset - 160), 340);

                // Must be in a URL/redirect/path/next context and NOT already checking !startsWith('//')
                if (preg_match('/redirect|next|return|target|url|path|dest|href|navigate/i', $window) !== 1) {
                    continue;
                }
                if (preg_match('#!\s*[\w$.]+\.startsWith\s*\(\s*[\'"]//[\'"]\s*\)|startsWith\s*\(\s*[\'"]//[\'"]\s*\)\s*\?\s*[\'"/]|\^/\(\?!/#', $window) === 1) {
                    continue;
                }

                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('Relative redirect check "%s" allows protocol-relative URLs like "//evil.com" to redirect off-site (CWE-601).', $rm[0][0]),
                    remediation: 'Also reject protocol-relative paths: `path.startsWith("/") && !path.startsWith("//")` (and verify with `new URL(path, location.origin).origin === location.origin`).',
                    line: $line,
                    snippet: $target->lineAt($line) ?? $rm[0][0],
                    severity: Severity::Medium,
                );
            }
        }

        return $findings;
    }

    private function hasWeakJsUrlDenylist(string $script): bool
    {
        return preg_match('/\.startsWith\s*\(\s*[\'"]javascript:/i', $script) === 1;
    }

    /**
     * @return list<string>
     */
    private function findTaintedJsVars(string $script): array
    {
        $vars = [];
        if (preg_match_all('/\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*([^\n;]+(?:URLSearchParams|location\.search|location\.hash|route\.query|event\.data)[^\n;]*)/i', $script, $matches)) {
            foreach ($matches[1] as $v) {
                $vars[] = $v;
            }
        }

        return array_values(array_unique($vars));
    }

    private function looksMinified(ScanTarget $target): bool
    {
        if (str_ends_with(strtolower($target->relativePath), '.min.js')) {
            return true;
        }
        $len = strlen($target->content);
        if ($len < 250) {
            return false;
        }
        $lines = substr_count(trim($target->content), "\n") + 1;

        return ($len / $lines) > 250;
    }
}
