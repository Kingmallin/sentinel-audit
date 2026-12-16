<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\AuthAccess;

use PhpParser\Node\Expr;
use PhpParser\Node\Expr\BinaryOp\Concat;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Detects bypassable security validation checks in PHP, Vue, and JS:
 *  - Validation regexes missing ^ or $ anchors (e.g. preg_match('/^[a-z]+/', $id) or /example\.com/.test(host))
 *  - Unescaped dots in domain/origin regex patterns (e.g. /^https:\/\/app.example.com$/ matches appXexampleXcom)
 *  - str_starts_with($path, $baseDir) on filesystem paths without a trailing "/" or DIRECTORY_SEPARATOR
 *    (allows sibling-prefix bypass: /srv/uploads_secret passes str_starts_with(..., '/srv/uploads'))
 *  - str_ends_with($host, 'example.com') / host.endsWith('example.com') without a leading "."
 *    (allows evilexample.com to bypass subdomain validation)
 */
final class WeakValidationCheckRule extends AbstractRule
{
    private const VALIDATION_VAR_REGEX = '/^(?:host|hostname|domain|origin|url|uri|redirect|next|return_?url|path|file|filename|filepath|dir|col|column|sort|order|table|ext|extension|email|username|slug|role|token|id|code|input|target|dest|destination)$/i';

    private const PATH_CONTEXT_REGEX = '/realpath|storage_path|public_path|base_path|resource_path|app_path|dirname|__DIR__|\$(?:path|real|full|target|file|base|root|dir|upload|storage|export)/i';

    public function id(): string
    {
        return 'AUTH_WEAK_VALIDATION_CHECK';
    }

    public function title(): string
    {
        return 'Bypassable validation check (unanchored regex, unescaped domain dot, or boundary-less prefix/suffix)';
    }

    public function description(): string
    {
        return 'Flags unanchored security regexes (missing ^/$), unescaped dots in domain regexes, str_starts_with() on paths/URLs without a trailing slash, and str_ends_with() on hostnames without a leading dot.';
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
        return 'CWE-185';
    }

    public function owasp(): ?string
    {
        return 'A01:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        return in_array($target->language, ['php', 'vue', 'javascript', 'typescript'], true);
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        if ($target->language === 'php') {
            return $this->analyzePhp($target, $context);
        }

        return $this->analyzeJsOrVue($target, $context);
    }

    /**
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzePhp(ScanTarget $target, ScanContext $context): array
    {
        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $finder = new NodeFinder();
        $findings = [];

        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $stmts = $scope['stmts'];
            $tainted = $scope['taintedVars'];

            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                if (!$call->name instanceof Name) {
                    continue;
                }
                $fn = strtolower($call->name->toString());
                $args = $call->getArgs();
                $line = $call->getStartLine();
                $lineText = (string) $target->lineAt($line);

                // 1. preg_match() validation regex checks: missing ^/$ or unescaped dot in domain pattern
                if ($fn === 'preg_match' && count($args) >= 2 && $args[0]->value instanceof String_) {
                    $pattern = $args[0]->value->value;
                    $subjectExpr = $args[1]->value;

                    // Skip capture-extraction calls with a 3rd $matches argument unless it looks like an explicit domain/URL check
                    $hasMatchesArg = count($args) >= 3;
                    $isValidationTarget = $this->isSecurityValidationSubject($subjectExpr, $tainted, $lineText, $context);
                    $parsedRegex = $this->parseRegexParts($pattern);

                    if ($parsedRegex !== null && (!$hasMatchesArg || $this->looksLikeDomainOrUrlRegex($parsedRegex['inner']))) {
                        $inner = $parsedRegex['inner'];
                        $modifiers = $parsedRegex['modifiers'];
                        $hasStart = preg_match('/^(?:\^|\\\\A)/', $inner) === 1;
                        $hasEnd = preg_match('/(?:\$|\\\\z|\\\\Z)$/', $inner) === 1;
                        $isDomainRegex = $this->looksLikeDomainOrUrlRegex($inner);

                        // Flag /m multiline modifier with ^/$ in validation regex (lets a second line bypass validation!)
                        if (
                            str_contains($modifiers, 'm')
                            && (str_starts_with($inner, '^') || str_ends_with($inner, '$'))
                            && ($isValidationTarget || $isDomainRegex || $this->looksLikeValidationPattern($inner))
                        ) {
                            $findings[] = $this->finding(
                                target: $target,
                                description: sprintf('Validation regex "%s" uses the /m (multiline) modifier with ^/$, allowing attacker input on another line (e.g. "valid\\nDROP TABLE") to bypass validation (CWE-185).', $pattern),
                                remediation: 'Remove the /m modifier and use \\A and \\z anchors so the entire string (with no extra lines) must match.',
                                line: $line,
                                snippet: $lineText,
                                severity: Severity::High,
                            );
                        }

                        // Flag unescaped dot in domain/URL regex (e.g. /^https:\/\/app.example.com$/)
                        if ($isDomainRegex && $this->hasUnescapedDomainDot($inner)) {
                            $findings[] = $this->finding(
                                target: $target,
                                description: sprintf('Domain/URL regex "%s" contains an unescaped dot (".") which matches any single character (e.g. "appXexampleXcom") (CWE-185).', $pattern),
                                remediation: 'Escape literal dots inside domain regexes as "\\." (e.g. /^https:\\/\\/app\\.example\\.com$/).',
                                line: $line,
                                snippet: $lineText,
                                severity: Severity::Medium,
                            );
                        }

                        // Flag unanchored or half-anchored validation regex (skip pure scheme prefix checks like /^https?:\/\//)
                        $isPureSchemePrefix = preg_match('/^\^https?\??:\\\\?\/\\\\?\/$/i', $inner) === 1;
                        if (!$isPureSchemePrefix && ($isDomainRegex || $isValidationTarget) && (!$hasStart || !$hasEnd)) {
                            $isTaintedSubject = $context->taintAnalyzer->taintSource($subjectExpr, $tainted) !== null;
                            if ($isDomainRegex || $isTaintedSubject || ($hasStart xor $hasEnd && $this->looksLikeValidationPattern($inner))) {
                                $findings[] = $this->finding(
                                    target: $target,
                                    description: sprintf('Validation regex "%s" is missing %s anchor(s), allowing attacker payloads before or after the matched substring to bypass validation (CWE-185).', $pattern, !$hasStart && !$hasEnd ? '^ and $' : (!$hasStart ? '^' : '$')),
                                    remediation: 'Anchor full-string validation regexes with ^ and $ (or \\A and \\z to also block trailing newlines).',
                                    line: $line,
                                    snippet: $lineText,
                                    severity: Severity::High,
                                );
                            }
                        }
                    }
                    continue;
                }

                // 2. str_starts_with($path, $base) without trailing "/" or DIRECTORY_SEPARATOR (CWE-22 / CWE-601)
                if ($fn === 'str_starts_with' && count($args) >= 2) {
                    $haystack = $args[0]->value;
                    $needle = $args[1]->value;

                    // Case 2a: URL prefix check without trailing slash: str_starts_with($url, 'https://example.com')
                    if ($needle instanceof String_ && preg_match('/^https?:\/\/[^\/]+$/i', $needle->value) === 1) {
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('URL prefix check str_starts_with(..., "%s") lacks a trailing "/", allowing bypasses like "%s.evil.com" (CWE-601).', $needle->value, $needle->value),
                            remediation: 'Append a trailing "/" or compare parse_url($url, PHP_URL_HOST) strictly against an allowlist.',
                            line: $line,
                            snippet: $lineText,
                            severity: Severity::Medium,
                        );
                        continue;
                    }

                    // Case 2b: Filesystem path containment check without trailing "/" or DIRECTORY_SEPARATOR
                    if (preg_match(self::PATH_CONTEXT_REGEX, $lineText) === 1 && !$this->endsWithPathSeparator($needle)) {
                        // Exclude non-path checks like str_starts_with($mime, 'image/') or str_starts_with($val, 'base64:')
                        if ($needle instanceof String_ && !str_contains($needle->value, '/') && !str_contains($needle->value, '\\')) {
                            continue;
                        }
                        $findings[] = $this->finding(
                            target: $target,
                            description: 'Filesystem containment check str_starts_with($path, $baseDir) omits a trailing "/" or DIRECTORY_SEPARATOR, allowing sibling-directory traversal (e.g. "/srv/uploads_secret" matches "/srv/uploads") (CWE-22).',
                            remediation: 'Append a trailing separator: `str_starts_with($realPath, rtrim($baseDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR)`.',
                            line: $line,
                            snippet: $lineText,
                            severity: Severity::High,
                        );
                    }
                    continue;
                }

                // 3. str_ends_with($host, 'example.com') without leading "." (CWE-346 / CWE-601)
                if ($fn === 'str_ends_with' && count($args) >= 2 && $args[1]->value instanceof String_) {
                    $suffix = trim($args[1]->value->value);
                    if (
                        !str_starts_with($suffix, '.')
                        && !str_starts_with($suffix, '/')
                        && preg_match('/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i', $suffix) === 1
                        && preg_match('/host|domain|origin|url|server|site|email|referer/i', $lineText) === 1
                    ) {
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('Hostname suffix check str_ends_with(..., "%s") lacks a leading dot ("."), allowing attacker domains like "evil%s" to pass (CWE-346).', $suffix, $suffix),
                            remediation: sprintf('Check `$host === "%s" || str_ends_with($host, ".%s")` instead.', $suffix, $suffix),
                            line: $line,
                            snippet: $lineText,
                            severity: Severity::High,
                        );
                    }
                }
            }
        }

        return $findings;
    }

    /**
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeJsOrVue(ScanTarget $target, ScanContext $context): array
    {
        $code = $target->content;
        $offsetLine = 0;

        if ($target->language === 'vue') {
            $doc = $context->vueParser->parse($target->content);
            if ($doc->script === null) {
                return [];
            }
            $code = $doc->script;
            $offsetLine = $doc->scriptStartLine - 1;
        }

        $findings = [];

        // 1. JS regex .test(host/origin/url/domain/redirect) AND named domain/origin/id regex constants missing ^/$ or with unescaped domain dot
        $regexSources = [];
        if (preg_match_all('/\/((?:\\\\.|[^\/\n])+)\/[gimsuy]*\.test\s*\(\s*([^)\n]+)\)/', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $regexSources[] = ['inner' => $m[1][0], 'subject' => trim($m[2][0]), 'offset' => (int) $m[0][1], 'raw' => $m[0][0]];
            }
        }
        if (preg_match_all('/\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*\/((?:\\\\.|[^\/\n])+)\/[gimsuy]*/', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $regexSources[] = ['inner' => $m[2][0], 'subject' => trim($m[1][0]), 'offset' => (int) $m[0][1], 'raw' => $m[0][0]];
            }
        }

        foreach ($regexSources as $src) {
            $inner = $src['inner'];
            $subject = $src['subject'];
            $line = substr_count(substr($code, 0, $src['offset']), "\n") + 1 + $offsetLine;
            $isDomainRegex = $this->looksLikeDomainOrUrlRegex($inner);
            $isSecSubject = preg_match('/host|domain|origin|url|redirect|next|href|path|file|email|\bid\b|id_|_id/i', $subject) === 1;

            if ($isDomainRegex && $this->hasUnescapedDomainDot($inner)) {
                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('JavaScript domain/URL regex "/%s/" contains an unescaped dot (".") matching any character (CWE-185).', $inner),
                    remediation: 'Escape literal dots in domain patterns as "\\.".',
                    line: $line,
                    snippet: $target->lineAt($line) ?? $src['raw'],
                    severity: Severity::Medium,
                );
            }

            $hasStart = str_starts_with($inner, '^');
            $hasEnd = str_ends_with($inner, '$');
            if (($isDomainRegex || $isSecSubject) && (!$hasStart || !$hasEnd)) {
                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('JavaScript validation regex "/%s/" is missing ^ or $ anchors, allowing bypass payloads outside the matched substring (CWE-185).', $inner),
                    remediation: 'Anchor the regex with both ^ and $ (e.g. /^https:\\/\\/app\\.example\\.com$/).',
                    line: $line,
                    snippet: $target->lineAt($line) ?? $src['raw'],
                    severity: Severity::High,
                );
            }
        }

        // 2. JS host/domain.endsWith('example.com') without leading dot (note: origin.endsWith is also caught by JsPostMessageOriginRule)
        if (preg_match_all('/\b(?:host|hostname|domain)\w*\.endsWith\s*\(\s*[\'"]([^\'"]+)[\'"]\s*\)/i', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $suffix = trim($m[1][0]);
                if (!str_starts_with($suffix, '.') && preg_match('/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i', $suffix) === 1) {
                    $line = substr_count(substr($code, 0, (int) $m[0][1]), "\n") + 1 + $offsetLine;
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf('Hostname suffix check .endsWith("%s") omits a leading dot ("."), allowing "evil%s" to pass (CWE-346).', $suffix, $suffix),
                        remediation: sprintf('Check `host === "%s" || host.endsWith(".%s")`.', $suffix, $suffix),
                        line: $line,
                        snippet: $target->lineAt($line) ?? $m[0][0],
                        severity: Severity::High,
                    );
                }
            }
        }

        return $findings;
    }

    /**
     * @param array<string, string> $tainted
     */
    private function isSecurityValidationSubject(Expr $subject, array $tainted, string $lineText, ScanContext $context): bool
    {
        if ($context->taintAnalyzer->taintSource($subject, $tainted) !== null) {
            return true;
        }
        if ($subject instanceof Variable && is_string($subject->name) && preg_match(self::VALIDATION_VAR_REGEX, $subject->name) === 1) {
            return true;
        }
        if (preg_match('/\b(?:abort_if|abort_unless|throw_if|throw_unless)\s*\(/i', $lineText) === 1) {
            return true;
        }

        return false;
    }

    /**
     * @return array{inner: string, modifiers: string}|null
     */
    private function parseRegexParts(string $pattern): ?array
    {
        $pattern = trim($pattern);
        if (strlen($pattern) < 3) {
            return null;
        }
        $delim = $pattern[0];
        if (!in_array($delim, ['/', '#', '~', '%', '!'], true)) {
            return null;
        }
        $last = strrpos($pattern, $delim);
        if ($last === false || $last === 0) {
            return null;
        }

        return [
            'inner' => substr($pattern, 1, $last - 1),
            'modifiers' => substr($pattern, $last + 1),
        ];
    }

    private function looksLikeDomainOrUrlRegex(string $inner): bool
    {
        // Matches https?://<domain> (with host characters after ://, not bare /^https?:\/\//) or domain.tld patterns
        if (preg_match('/https?\??:\\\\?\/\\\\?\/[a-z0-9\[\(]/i', $inner) === 1) {
            return true;
        }

        return preg_match('/[a-z0-9-]\\\\?\.(?:com|net|org|io|dev|app|co|uk|gov|edu|example|test|local|internal|cloud)\b/i', $inner) === 1;
    }

    private function looksLikeValidationPattern(string $inner): bool
    {
        // Looks like a format allowlist (e.g. ^[a-z0-9_-]+, ^\d+, ^[A-Z]+), NOT a file-extension suffix check like \.(png|jpg)$
        return preg_match('/^\^(?:\[[^\]]+\]|\\\\[dw])[+*?{]/', $inner) === 1;
    }

    private function hasUnescapedDomainDot(string $inner): bool
    {
        // Look for an unescaped dot between alphanumeric domain labels (excluding .* / .+ / .? wildcard quantifiers)
        return preg_match('/(?<!\\\\)[a-z0-9-]\.(?![*+?{])[a-z0-9-]{2,}/i', $inner) === 1;
    }

    private function endsWithPathSeparator(Expr $needle): bool
    {
        if ($needle instanceof String_) {
            return str_ends_with($needle->value, '/') || str_ends_with($needle->value, '\\');
        }

        if ($needle instanceof Concat) {
            if ($needle->right instanceof String_ && ($needle->right->value === '/' || $needle->right->value === '\\')) {
                return true;
            }
            if ($needle->right instanceof Expr\ConstFetch && strtoupper($needle->right->name->toString()) === 'DIRECTORY_SEPARATOR') {
                return true;
            }
        }

        return false;
    }
}
