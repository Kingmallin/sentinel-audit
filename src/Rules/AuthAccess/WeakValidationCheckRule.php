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
use SentinelAudit\Core\TargetType;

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
        return Category::authAccess();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::high();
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
        $seenKeys = [];

        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $stmts = $scope['stmts'];
            /** @var array<string, Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];

            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                if (!$call->name instanceof Name) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                $fn = strtolower($call->name->toString());
                $args = $call->getArgs();
                $line = $call->getStartLine();
                $lineText = (string) $target->lineAt($line);

                // 0. ReDoS (CWE-1333) in preg_match / preg_match_all / preg_replace / preg_split / preg_replace_callback / preg_filter / preg_grep on tainted input
                if (
                    in_array($fn, ['preg_match', 'preg_match_all', 'preg_replace', 'preg_split', 'preg_replace_callback', 'preg_filter', 'preg_grep'], true)
                    && isset($args[0])
                ) {
                    $patternStr = $this->resolvePatternString($args[0]->value, $varExprs);
                    $subjectIdx = in_array($fn, ['preg_replace', 'preg_replace_callback', 'preg_filter'], true) ? 2 : 1;
                    if ($patternStr !== null && isset($args[$subjectIdx])) {
                        $parsedForRedos = $this->parseRegexParts($patternStr);
                        if (
                            $parsedForRedos !== null
                            && $context->taintAnalyzer->taintSourceForScope($args[$subjectIdx]->value, $scope) !== null
                        ) {
                            $redosReason = $this->detectReDoS($parsedForRedos['inner'], str_contains($parsedForRedos['modifiers'], 'i'));
                            if ($redosReason !== null) {
                                $key = 'redos:' . $line;
                                if (!isset($seenKeys[$key])) {
                                    $seenKeys[$key] = true;
                                    $findings[] = $this->finding(
                                        $target,
                                        sprintf('Regex "%s" in %s() on user-controlled input is vulnerable to catastrophic backtracking / ReDoS (%s) (CWE-1333).', $patternStr, $fn, $redosReason),
                                        'Eliminate nested unbounded quantifiers or overlapping alternations (use possessive quantifiers `++`/`*+`, atomic groups `(?>...)`, or bounded repetition `{1,N}`).',
                                        $line,
                                        $lineText,
                                        Severity::high(),
                                    );
                                }
                            }
                        }
                    }
                }

                // 1. preg_match() validation regex checks: missing ^/$ or unescaped dot in domain pattern
                if ($fn === 'preg_match' && count($args) >= 2) {
                    $pattern = $this->resolvePatternString($args[0]->value, $varExprs);
                    if ($pattern === null) {
                        continue;
                    }
                    $subjectExpr = $args[1]->value;

                    // Skip capture-extraction calls with a 3rd $matches argument unless it looks like an explicit domain/URL check
                    $hasMatchesArg = count($args) >= 3;
                    $isValidationTarget = $this->isSecurityValidationSubject($subjectExpr, $scope, $lineText, $context);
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
                            $key = 'regex_m:' . $line;
                            if (!isset($seenKeys[$key])) {
                                $seenKeys[$key] = true;
                                $findings[] = $this->finding(
                                    $target,
                                    sprintf('Validation regex "%s" uses the /m (multiline) modifier with ^/$, allowing attacker input on another line (e.g. "valid\\nDROP TABLE") to bypass validation (CWE-185).', $pattern),
                                    'Remove the /m modifier and use \\A and \\z anchors so the entire string (with no extra lines) must match.',
                                    $line,
                                    $lineText,
                                    Severity::high(),
                                );
                            }
                        }

                        // Flag unescaped dot in domain/URL regex (e.g. /^https:\/\/app.example.com$/)
                        if ($isDomainRegex && $this->hasUnescapedDomainDot($inner)) {
                            $key = 'regex_dot:' . $line;
                            if (!isset($seenKeys[$key])) {
                                $seenKeys[$key] = true;
                                $findings[] = $this->finding(
                                    $target,
                                    sprintf('Domain/URL regex "%s" contains an unescaped dot (".") which matches any single character (e.g. "appXexampleXcom") (CWE-185).', $pattern),
                                    'Escape literal dots inside domain regexes as "\\." (e.g. /^https:\\/\\/app\\.example\\.com$/).',
                                    $line,
                                    $lineText,
                                    Severity::medium(),
                                );
                            }
                        }

                        // Flag unanchored or half-anchored validation regex (skip pure scheme prefix, file-extension suffix, and config line-indent matchers)
                        $isPureSchemePrefix = preg_match('/^\^https?\??:\\\\?\/\\\\?\/$/i', $inner) === 1;
                        $isExtSuffix = $this->isFileExtensionSuffixRegex($inner);
                        $isLineIndentDirective = !$isDomainRegex && preg_match('/^\^\\\\s\*/', $inner) === 1;
                        if (!$isPureSchemePrefix && !$isExtSuffix && !$isLineIndentDirective && ($isDomainRegex || $isValidationTarget) && (!$hasStart || !$hasEnd)) {
                            $isTaintedSubject = $context->taintAnalyzer->taintSourceForScope($subjectExpr, $scope) !== null;
                            if ($isDomainRegex || $isTaintedSubject || ($hasStart xor $hasEnd && $this->looksLikeValidationPattern($inner))) {
                                $key = 'regex_anchor:' . $line;
                                if (!isset($seenKeys[$key])) {
                                    $seenKeys[$key] = true;
                                    $findings[] = $this->finding(
                                        $target,
                                        sprintf('Validation regex "%s" is missing %s anchor(s), allowing attacker payloads before or after the matched substring to bypass validation (CWE-185).', $pattern, !$hasStart && !$hasEnd ? '^ and $' : (!$hasStart ? '^' : '$')),
                                        'Anchor full-string validation regexes with ^ and $ (or \\A and \\z to also block trailing newlines).',
                                        $line,
                                        $lineText,
                                        Severity::high(),
                                    );
                                }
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
                            $target,
                            sprintf('URL prefix check str_starts_with(..., "%s") lacks a trailing "/", allowing bypasses like "%s.evil.com" (CWE-601).', $needle->value, $needle->value),
                            'Append a trailing "/" or compare parse_url($url, PHP_URL_HOST) strictly against an allowlist.',
                            $line,
                            $lineText,
                            Severity::medium(),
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
                            $target,
                            'Filesystem containment check str_starts_with($path, $baseDir) omits a trailing "/" or DIRECTORY_SEPARATOR, allowing sibling-directory traversal (e.g. "/srv/uploads_secret" matches "/srv/uploads") (CWE-22).',
                            'Append a trailing separator: `str_starts_with($realPath, rtrim($baseDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR)`.',
                            $line,
                            $lineText,
                            Severity::high(),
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
                            $target,
                            sprintf('Hostname suffix check str_ends_with(..., "%s") lacks a leading dot ("."), allowing attacker domains like "evil%s" to pass (CWE-346).', $suffix, $suffix),
                            sprintf('Check `$host === "%s" || str_ends_with($host, ".%s")` instead.', $suffix, $suffix),
                            $line,
                            $lineText,
                            Severity::high(),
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
        $seenKeys = [];
        $lowerPath = strtolower(str_replace('\\', '/', $target->relativePath));
        $isCompiledOrMinified = $target->type === TargetType::compiledAsset()
            || str_ends_with($lowerPath, '.min.js')
            || str_ends_with($lowerPath, '.min.mjs')
            || str_ends_with($lowerPath, '.bundle.js');

        // Mask comments (preserving strings) and comments+strings (preserving regex literals)
        $codeNoComments = $this->maskJsCommentsAndStrings($code, false);
        $codeNoCommentsOrStrings = $this->maskJsCommentsAndStrings($code, true);

        // 1. JS regex .test(host/origin/url/domain/redirect) AND named domain/origin/id regex constants missing ^/$ or with unescaped domain dot
        $regexSources = [];
        if (preg_match_all('/\/((?:\\\\.|\[(?:\\\\.|[^\]\\\\\n])*+\]|[^\/\\\\\[\n])+)\/[gimsuyd]*\.test\s*\(\s*([^)\n]+)\)/', $codeNoCommentsOrStrings, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $regexSources[] = ['inner' => $m[1][0], 'subject' => trim($m[2][0]), 'offset' => (int) $m[0][1], 'raw' => $m[0][0]];
            }
        }
        if (preg_match_all('/\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*\/((?:\\\\.|\[(?:\\\\.|[^\]\\\\\n])*+\]|[^\/\\\\\[\n])+)\/[gimsuyd]*/', $codeNoCommentsOrStrings, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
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
                $key = 'js_dot:' . $line;
                if (!isset($seenKeys[$key])) {
                    $seenKeys[$key] = true;
                    $findings[] = $this->finding(
                        $target,
                        sprintf('JavaScript domain/URL regex "/%s/" contains an unescaped dot (".") matching any character (CWE-185).', $inner),
                        'Escape literal dots in domain patterns as "\\.".',
                        $line,
                        $target->lineAt($line) ?? $src['raw'],
                        Severity::medium(),
                    );
                }
            }

            $hasStart = str_starts_with($inner, '^');
            $hasEnd = str_ends_with($inner, '$');
            $isPureSchemePrefix = preg_match('/^\^https?\??:\\\\?\/\\\\?\/$/i', $inner) === 1;
            $isExtSuffix = $this->isFileExtensionSuffixRegex($inner);
            if (!$isPureSchemePrefix && !$isExtSuffix && ($isDomainRegex || $isSecSubject) && (!$hasStart || !$hasEnd)) {
                $key = 'js_anchor:' . $line;
                if (!isset($seenKeys[$key])) {
                    $seenKeys[$key] = true;
                    $findings[] = $this->finding(
                        $target,
                        sprintf('JavaScript validation regex "/%s/" is missing ^ or $ anchors, allowing bypass payloads outside the matched substring (CWE-185).', $inner),
                        'Anchor the regex with both ^ and $ (e.g. /^https:\\/\\/app\\.example\\.com$/).',
                        $line,
                        $target->lineAt($line) ?? $src['raw'],
                        Severity::high(),
                    );
                }
            }
        }

        // 1b. ReDoS (CWE-1333) in JS/TS/Vue regex literals and new RegExp(...) (skip compiled/minified assets)
        if (!$isCompiledOrMinified) {
            $jsRegexLiterals = [];

            if (preg_match_all('/(?<![a-zA-Z0-9_$\)\]\/:])\/((?:\\\\.|\[(?:\\\\.|[^\]\\\\\n])*+\]|[^\/\\\\\[\n])+)\/([gimsuyd]*)/', $codeNoCommentsOrStrings, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                foreach ($matches as $m) {
                    $jsRegexLiterals[] = ['inner' => $m[1][0], 'flags' => $m[2][0], 'offset' => (int) $m[0][1], 'raw' => $m[0][0]];
                }
            }
            if (preg_match_all('/\bnew\s+RegExp\s*\(\s*([\'"])((?:\\\\.|(?!\1)[^\\\\\n])++)\1(?:\s*,\s*[\'"]([gimsuyd]*)[\'"])?/', $codeNoComments, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                foreach ($matches as $m) {
                    $jsRegexLiterals[] = [
                        'inner' => stripcslashes($m[2][0]),
                        'flags' => isset($m[3]) ? $m[3][0] : '',
                        'offset' => (int) $m[0][1],
                        'raw' => $m[0][0],
                    ];
                }
            }
            if (preg_match_all('/\bnew\s+RegExp\s*\(\s*`((?:\\\\.|(?!\$\{)[^`\\\\\n])++)`(?:\s*,\s*[\'"]([gimsuyd]*)[\'"])?/', $codeNoComments, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                foreach ($matches as $m) {
                    $jsRegexLiterals[] = [
                        'inner' => stripcslashes($m[1][0]),
                        'flags' => isset($m[2]) ? $m[2][0] : '',
                        'offset' => (int) $m[0][1],
                        'raw' => $m[0][0],
                    ];
                }
            }

            foreach ($jsRegexLiterals as $lit) {
                $redosReason = $this->detectReDoS($lit['inner'], str_contains($lit['flags'], 'i'));
                if ($redosReason !== null) {
                    $line = substr_count(substr($code, 0, $lit['offset']), "\n") + 1 + $offsetLine;
                    $key = 'js_redos:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            sprintf('JavaScript regex "/%s/" is vulnerable to catastrophic backtracking / ReDoS (%s) (CWE-1333).', $lit['inner'], $redosReason),
                            'Rewrite the regex to remove nested unbounded quantifiers or overlapping alternations (use disjoint character classes or bounded repetition `{1,N}`).',
                            $line,
                            $target->lineAt($line) ?? $lit['raw'],
                            Severity::high(),
                        );
                    }
                }
            }
        }

        // 2. JS host/domain.endsWith('example.com') without leading dot (note: origin.endsWith is also caught by JsPostMessageOriginRule)
        if (preg_match_all('/\b(?:host|hostname|domain)\w*\.endsWith\s*\(\s*[\'"]([^\'"]+)[\'"]\s*\)/i', $codeNoComments, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $suffix = trim($m[1][0]);
                if (!str_starts_with($suffix, '.') && preg_match('/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i', $suffix) === 1) {
                    $line = substr_count(substr($code, 0, (int) $m[0][1]), "\n") + 1 + $offsetLine;
                    $findings[] = $this->finding(
                        $target,
                        sprintf('Hostname suffix check .endsWith("%s") omits a leading dot ("."), allowing "evil%s" to pass (CWE-346).', $suffix, $suffix),
                        sprintf('Check `host === "%s" || host.endsWith(".%s")`.', $suffix, $suffix),
                        $line,
                        $target->lineAt($line) ?? $m[0][0],
                        Severity::high(),
                    );
                }
            }
        }

        return $findings;
    }

    /**
     * Resolves a regex pattern argument from a String_ literal or a variable assigned a String_ in $varExprs.
     *
     * @param array<string, Expr> $varExprs
     */
    private function resolvePatternString(Expr $expr, array $varExprs, int $depth = 0): ?string
    {
        if ($depth > 4) {
            return null;
        }
        if ($expr instanceof String_) {
            return $expr->value;
        }
        if ($expr instanceof Variable && is_string($expr->name) && isset($varExprs[$expr->name])) {
            return $this->resolvePatternString($varExprs[$expr->name], $varExprs, $depth + 1);
        }

        return null;
    }

    /**
     * @param array<string, mixed> $scope
     */
    private function isSecurityValidationSubject(Expr $subject, array $scope, string $lineText, ScanContext $context): bool
    {
        if ($context->taintAnalyzer->taintSourceForScope($subject, $scope) !== null) {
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

    private function isFileExtensionSuffixRegex(string $inner): bool
    {
        // Matches file-extension suffix checks like \.pdf$, \.(png|jpg)$, \.(?:png|jpe?g|gif|webp)$
        return preg_match('/^\\\\\.(?:\((?:\?:)?)?[a-z0-9|?_-]+\)?\$$/i', $inner) === 1;
    }

    /**
     * Detects catastrophic backtracking (ReDoS, CWE-1333) patterns in regex body $inner:
     *  - Nested unbounded quantifiers such as `([a-z]+)+`, `(\w+\s*)*`, `(.+)+`, `([^/]+)+`
     *  - Overlapping alternations inside an unbounded quantifier such as `(a|aa)+`, `(\w|\d)+`
     * Skips atomic groups `(?>...)`, possessive quantifiers `++`/`*+`/`{n,}+`, bounded `{n,m}`,
     * and groups separated by a required disjoint concrete delimiter (e.g. `([a-z0-9-]+\.)+`,
     * `([a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+`, `([^\s]+\s)+`, `([a-z]+[-_])+`).
     */
    private function detectReDoS(string $inner, bool $caseInsensitive = false): ?string
    {
        $len = strlen($inner);
        if ($len < 4) {
            return null;
        }

        /** @var list<array{isAtomic: bool, isLookaround: bool, hasInnerUnbounded: bool, alternatives: list<list<array{atom: string, atoms: list<string>, raw: string, unbounded: bool, possessive: bool, optional: bool}>>}> $stack */
        $stack = [];
        $i = 0;

        while ($i < $len) {
            $ch = $inner[$i];

            if ($ch === '(') {
                $isAtomic = false;
                $isLookaround = false;
                $i++;
                if ($i < $len && $inner[$i] === '?') {
                    $rest = substr($inner, $i, 4);
                    if (str_starts_with($rest, '?>')) {
                        $isAtomic = true;
                        $i += 2;
                    } elseif (str_starts_with($rest, '?<=') || str_starts_with($rest, '?<!')) {
                        $isLookaround = true;
                        $i += 3;
                    } elseif (str_starts_with($rest, '?=') || str_starts_with($rest, '?!')) {
                        $isLookaround = true;
                        $i += 2;
                    } elseif (str_starts_with($rest, '?:')) {
                        $i += 2;
                    } elseif (preg_match('/^\?(?:P?<[^>]+>|P?\'[^\']+\'|[imsuxU-]+:)/', substr($inner, $i), $gm) === 1) {
                        $i += strlen($gm[0]);
                    }
                }
                $stack[] = [
                    'isAtomic' => $isAtomic,
                    'isLookaround' => $isLookaround,
                    'hasInnerUnbounded' => false,
                    'alternatives' => [[]],
                ];
                continue;
            }

            if ($ch === '|') {
                if ($stack !== []) {
                    $topIdx = count($stack) - 1;
                    $stack[$topIdx]['alternatives'][] = [];
                }
                $i++;
                continue;
            }

            if ($ch === ')') {
                $i++;
                if ($stack === []) {
                    continue;
                }
                $frame = array_pop($stack);
                $q = $this->readQuantifier($inner, $i);
                $i = $q['nextPos'];

                if ($q['unbounded'] && !$q['possessive'] && !$frame['isAtomic'] && !$frame['isLookaround']) {
                    if ($frame['hasInnerUnbounded'] && !$this->allAlternativesHaveRequiredDisjointDelimiter($frame['alternatives'], $caseInsensitive)) {
                        return 'nested unbounded quantifiers';
                    }
                    if (count($frame['alternatives']) >= 2 && $this->hasOverlappingAlternation($frame['alternatives'], $caseInsensitive)) {
                        return 'overlapping alternation inside unbounded quantifier';
                    }
                }

                if ($stack !== []) {
                    $parentIdx = count($stack) - 1;
                    $groupPropagatesUnbounded = !$frame['isAtomic']
                        && !$frame['isLookaround']
                        && ($frame['hasInnerUnbounded'] || ($q['unbounded'] && !$q['possessive']));
                    if ($groupPropagatesUnbounded) {
                        $stack[$parentIdx]['hasInnerUnbounded'] = true;
                    }

                    // Propagate concrete inner character sets/atoms instead of opaque '__GROUP__'
                    $innerAtoms = [];
                    foreach ($frame['alternatives'] as $altTokens) {
                        foreach ($altTokens as $t) {
                            foreach ($t['atoms'] as $a) {
                                $innerAtoms[$a] = $a;
                            }
                        }
                    }
                    $propagatedAtoms = $innerAtoms !== [] ? array_values($innerAtoms) : ['__GROUP__'];

                    $altIdx = count($stack[$parentIdx]['alternatives']) - 1;
                    $stack[$parentIdx]['alternatives'][$altIdx][] = [
                        'atom' => '__GROUP__',
                        'atoms' => $propagatedAtoms,
                        'raw' => '__GROUP__' . $q['raw'],
                        'unbounded' => $groupPropagatesUnbounded,
                        'possessive' => $q['possessive'],
                        'optional' => $q['optional'],
                    ];
                }
                continue;
            }

            // Read a single regex atom: character class [...], escape \x, or literal char
            if ($ch === '[') {
                $start = $i;
                $i++;
                if ($i < $len && $inner[$i] === '^') {
                    $i++;
                }
                if ($i < $len && $inner[$i] === ']') {
                    $i++;
                }
                while ($i < $len && $inner[$i] !== ']') {
                    if ($inner[$i] === '\\' && $i + 1 < $len) {
                        $i += 2;
                    } else {
                        $i++;
                    }
                }
                if ($i < $len && $inner[$i] === ']') {
                    $i++;
                }
                $atom = substr($inner, $start, $i - $start);
            } elseif ($ch === '\\' && $i + 1 < $len) {
                $atom = substr($inner, $i, 2);
                $i += 2;
            } else {
                $atom = $ch;
                $i++;
            }

            $q = $this->readQuantifier($inner, $i);
            $i = $q['nextPos'];

            if ($stack !== []) {
                $topIdx = count($stack) - 1;
                if ($q['unbounded'] && !$q['possessive']) {
                    $stack[$topIdx]['hasInnerUnbounded'] = true;
                }
                $altIdx = count($stack[$topIdx]['alternatives']) - 1;
                $stack[$topIdx]['alternatives'][$altIdx][] = [
                    'atom' => $atom,
                    'atoms' => [$atom],
                    'raw' => $atom . $q['raw'],
                    'unbounded' => $q['unbounded'] && !$q['possessive'],
                    'possessive' => $q['possessive'],
                    'optional' => $q['optional'],
                ];
            }
        }

        return null;
    }

    /**
     * @return array{raw: string, unbounded: bool, possessive: bool, optional: bool, nextPos: int}
     */
    private function readQuantifier(string $s, int $pos): array
    {
        $len = strlen($s);
        if ($pos >= $len) {
            return ['raw' => '', 'unbounded' => false, 'possessive' => false, 'optional' => false, 'nextPos' => $pos];
        }

        $ch = $s[$pos];
        if ($ch === '+' || $ch === '*' || $ch === '?') {
            $next = $pos + 1;
            $possessive = false;
            if ($next < $len && ($s[$next] === '+' || $s[$next] === '?')) {
                $possessive = ($s[$next] === '+');
                $next++;
            }

            return [
                'raw' => substr($s, $pos, $next - $pos),
                'unbounded' => $ch === '+' || $ch === '*',
                'possessive' => $possessive,
                'optional' => $ch === '*' || $ch === '?',
                'nextPos' => $next,
            ];
        }

        if ($ch === '{' && preg_match('/^\{(\d+)(?:,(\d*))?\}([+?]?)/', substr($s, $pos), $m) === 1) {
            $raw = $m[0];
            $min = (int) $m[1];
            $hasComma = str_contains($raw, ',');
            $maxStr = $m[2] ?? '';
            $mod = $m[3] ?? '';

            return [
                'raw' => $raw,
                'unbounded' => $hasComma && $maxStr === '',
                'possessive' => $mod === '+',
                'optional' => $min === 0,
                'nextPos' => $pos + strlen($raw),
            ];
        }

        return ['raw' => '', 'unbounded' => false, 'possessive' => false, 'optional' => false, 'nextPos' => $pos];
    }

    /**
     * Returns true if every alternative containing an unbounded token also contains a REQUIRED
     * concrete delimiter token that cannot match any atom of that unbounded token (e.g. `([a-z0-9-]+\.)+`).
     *
     * @param list<list<array{atom: string, atoms: list<string>, raw: string, unbounded: bool, possessive: bool, optional: bool}>> $alternatives
     */
    private function allAlternativesHaveRequiredDisjointDelimiter(array $alternatives, bool $caseInsensitive = false): bool
    {
        foreach ($alternatives as $tokens) {
            $tokenCount = count($tokens);
            $unboundedIndices = [];
            foreach ($tokens as $idx => $tok) {
                if ($tok['unbounded']) {
                    $unboundedIndices[] = $idx;
                }
            }
            if ($unboundedIndices === []) {
                continue;
            }

            // Every gap between consecutive unbounded tokens (cyclically, including wrap-around
            // from the last unbounded token back to the first across outer quantifier repetitions)
            // MUST contain a required concrete delimiter disjoint from both adjacent unbounded tokens
            // (or the two adjacent non-optional concrete unbounded tokens must themselves be disjoint).
            // This rejects `([a-z]+-[a-z]+)+` (unbounded tokens on both sides of `-` with no boundary
            // delimiter) while preserving linear patterns like `([a-z0-9-]+\.)+`, `([^\/]+\/)+`, and `([a-z]+\s+)+`.
            $unbCount = count($unboundedIndices);
            for ($k = 0; $k < $unbCount; $k++) {
                $uIdx = $unboundedIndices[$k];
                $nextUIdx = $unboundedIndices[($k + 1) % $unbCount];
                $uTok = $tokens[$uIdx];
                $nextUTok = $tokens[$nextUIdx];

                $foundDisjointBetween = false;
                $pos = ($uIdx + 1) % $tokenCount;
                while ($pos !== $nextUIdx) {
                    $sepTok = $tokens[$pos];
                    if (!$sepTok['optional'] && $sepTok['atom'] !== '__GROUP__') {
                        if (
                            $this->isTokenDisjointFromSeparator($uTok, $sepTok['atom'], $caseInsensitive)
                            && ($uIdx === $nextUIdx || $this->isTokenDisjointFromSeparator($nextUTok, $sepTok['atom'], $caseInsensitive))
                        ) {
                            $foundDisjointBetween = true;
                            break;
                        }
                    }
                    $pos = ($pos + 1) % $tokenCount;
                }

                if (
                    !$foundDisjointBetween
                    && $uIdx !== $nextUIdx
                    && !$uTok['optional']
                    && !$nextUTok['optional']
                    && $uTok['atom'] !== '__GROUP__'
                    && $nextUTok['atom'] !== '__GROUP__'
                    && $this->isTokenDisjointFromSeparator($uTok, $nextUTok['atom'], $caseInsensitive)
                ) {
                    $foundDisjointBetween = true;
                }

                if (!$foundDisjointBetween) {
                    return false;
                }
            }
        }

        return true;
    }

    /**
     * @param array{atom: string, atoms: list<string>, raw: string, unbounded: bool, possessive: bool, optional: bool} $tok
     */
    private function isTokenDisjointFromSeparator(array $tok, string $sepAtom, bool $caseInsensitive): bool
    {
        foreach ($tok['atoms'] as $uAtom) {
            if (!$this->isConcreteSeparatorDisjointFrom($uAtom, $sepAtom, $caseInsensitive)) {
                return false;
            }
        }

        return true;
    }

    private function compileSingleAtomRegex(string $atom, string $flags): string
    {
        return "\x01\\A" . str_replace("\x01", '\\x01', $atom) . "\\z\x01" . $flags;
    }

    private function isConcreteSeparatorDisjointFrom(string $unboundedAtom, string $sepAtom, bool $caseInsensitive = false): bool
    {
        if (
            $unboundedAtom === '.'
            || $unboundedAtom === '__GROUP__'
            || $sepAtom === '.'
            || $sepAtom === '__GROUP__'
            || in_array($sepAtom, ['^', '$', '\b', '\B', '\A', '\Z', '\z'], true)
        ) {
            return false;
        }
        $matchAllClasses = ['[\s\s]', '[\d\d]', '[\w\w]'];
        if (in_array(strtolower($unboundedAtom), $matchAllClasses, true) || in_array(strtolower($sepAtom), $matchAllClasses, true)) {
            return false;
        }

        // Fast path for single literal separator character (e.g. '\.' -> '.', '\/' -> '/', ',' -> ',')
        $sepChar = null;
        if (strlen($sepAtom) === 1) {
            $sepChar = $sepAtom;
        } elseif (strlen($sepAtom) === 2 && $sepAtom[0] === '\\' && !ctype_alpha($sepAtom[1])) {
            $sepChar = $sepAtom[1];
        }

        $flags = $caseInsensitive ? 'i' : '';

        if ($sepChar !== null) {
            $patU = $this->compileSingleAtomRegex($unboundedAtom, $flags);
            $res = @preg_match($patU, $sepChar);

            return $res === 0;
        }

        // General disjointness check for shorthand classes (\s, \d, \w, \S, \D, \W) and character classes ([-_], [^\s], etc.)
        $isCharClassOrShorthand = (str_starts_with($sepAtom, '[') && str_ends_with($sepAtom, ']'))
            || in_array($sepAtom, ['\s', '\S', '\d', '\D', '\w', '\W'], true);
        if (!$isCharClassOrShorthand) {
            return false;
        }

        $patU = $this->compileSingleAtomRegex($unboundedAtom, $flags);
        $patS = $this->compileSingleAtomRegex($sepAtom, $flags);
        $sampleChars = $this->asciiSampleChars();
        $sepMatchedAny = false;
        $len = strlen($sampleChars);

        for ($k = 0; $k < $len; $k++) {
            $ch = $sampleChars[$k];
            $mS = @preg_match($patS, $ch);
            if ($mS === false) {
                return false;
            }
            if ($mS === 1) {
                $sepMatchedAny = true;
                $mU = @preg_match($patU, $ch);
                if ($mU === false || $mU === 1) {
                    return false;
                }
            }
        }

        return $sepMatchedAny;
    }

    /**
     * Checks whether two alternatives inside `(A|B)+` overlap in a way that causes exponential
     * backtracking (e.g. `(a|aa)+`, `(a|a?)+`, `(\w|\d)+`, `([a-z]|[a-z0-9])+`, `(.|a)+`).
     * Does NOT flag disjoint-separated branches like `(?:[a-z]|[a-z]-[a-z])+`.
     *
     * @param list<list<array{atom: string, atoms: list<string>, raw: string, unbounded: bool, possessive: bool, optional: bool}>> $alternatives
     */
    private function hasOverlappingAlternation(array $alternatives, bool $caseInsensitive = false): bool
    {
        $rawAlts = [];
        foreach ($alternatives as $tokens) {
            $str = '';
            foreach ($tokens as $tok) {
                $str .= $tok['raw'];
            }
            if ($str !== '') {
                $rawAlts[] = ['str' => $str, 'tokens' => $tokens];
            }
        }

        $count = count($rawAlts);
        for ($i = 0; $i < $count; $i++) {
            for ($j = $i + 1; $j < $count; $j++) {
                $a = $rawAlts[$i]['str'];
                $b = $rawAlts[$j]['str'];
                $tokensA = $rawAlts[$i]['tokens'];
                $tokensB = $rawAlts[$j]['tokens'];

                if ($a === $b) {
                    return true;
                }

                // Optional variant overlap: (a|a?)+
                if ($a === $b . '?' || $b === $a . '?') {
                    return true;
                }

                // Prefix+suffix / repetition overlap: (a|aa)+, (ab|abab)+, (a|a[a-z]a)+
                // Do NOT flag when an intervening required token is disjoint from the shorter branch (e.g. ([a-z]|[a-z]-[a-z])+)
                if (strlen($a) > 0 && strlen($b) > strlen($a) && str_starts_with($b, $a) && str_ends_with($b, $a)) {
                    if ($this->isTruePrefixSuffixOverlap($a, $tokensA, $b, $tokensB, $caseInsensitive)) {
                        return true;
                    }
                }
                if (strlen($b) > 0 && strlen($a) > strlen($b) && str_starts_with($a, $b) && str_ends_with($a, $b)) {
                    if ($this->isTruePrefixSuffixOverlap($b, $tokensB, $a, $tokensA, $caseInsensitive)) {
                        return true;
                    }
                }

                // Single-atom overlapping character classes/shorthands: (\w|\d)+, ([a-z]|[a-z0-9])+, (.|a)+
                if (count($tokensA) === 1 && count($tokensB) === 1) {
                    $atomA = $tokensA[0]['atom'];
                    $atomB = $tokensB[0]['atom'];
                    if ($this->singleAtomsOverlap($atomA, $atomB, $caseInsensitive)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * @param list<array{atom: string, atoms: list<string>, raw: string, unbounded: bool, possessive: bool, optional: bool}> $shortTokens
     * @param list<array{atom: string, atoms: list<string>, raw: string, unbounded: bool, possessive: bool, optional: bool}> $longTokens
     */
    private function isTruePrefixSuffixOverlap(
        string $shortStr,
        array $shortTokens,
        string $longStr,
        array $longTokens,
        bool $caseInsensitive
    ): bool {
        // Exact repetition of shorter branch (e.g. (a|aa)+, (ab|abab)+, (a|aaa)+)
        if (str_replace($shortStr, '', $longStr) === '') {
            return true;
        }

        $shortCount = count($shortTokens);
        $longCount = count($longTokens);
        if ($longCount <= 2 * $shortCount) {
            return true;
        }

        // Check intervening tokens between the matching prefix and suffix
        $middleTokens = array_slice($longTokens, $shortCount, $longCount - 2 * $shortCount);
        foreach ($middleTokens as $midTok) {
            if ($midTok['optional'] || $midTok['atom'] === '__GROUP__') {
                continue;
            }
            $disjointFromAllShort = true;
            foreach ($shortTokens as $sTok) {
                foreach ($sTok['atoms'] as $sAtom) {
                    if (!$this->isConcreteSeparatorDisjointFrom($sAtom, $midTok['atom'], $caseInsensitive)) {
                        $disjointFromAllShort = false;
                        break 2;
                    }
                }
            }
            if ($disjointFromAllShort) {
                return false;
            }
        }

        return true;
    }

    private function singleAtomsOverlap(string $a, string $b, bool $caseInsensitive = false): bool
    {
        if ($a === '__GROUP__' || $b === '__GROUP__') {
            return false;
        }
        if ($a === '.' || $b === '.') {
            return true;
        }
        if ($a === $b) {
            return true;
        }

        $flags = $caseInsensitive ? 'i' : '';
        $sampleChars = $this->asciiSampleChars();
        $patA = $this->compileSingleAtomRegex($a, $flags);
        $patB = $this->compileSingleAtomRegex($b, $flags);

        $len = strlen($sampleChars);
        for ($k = 0; $k < $len; $k++) {
            $ch = $sampleChars[$k];
            if (@preg_match($patA, $ch) === 1 && @preg_match($patB, $ch) === 1) {
                return true;
            }
        }

        return false;
    }

    private function asciiSampleChars(): string
    {
        static $chars = null;
        if ($chars === null) {
            $buf = " \t\n\r\f\v";
            for ($c = 33; $c <= 126; $c++) {
                $buf .= chr($c);
            }
            $chars = $buf;
        }

        return $chars;
    }

    /**
     * Single-pass linear-time JS/TS lexer that strips // and /* comments, and optionally masks
     * string/template literals ('...', "...", `...`) with spaces while preserving regex literals
     * and exact byte offsets / line numbers.
     */
    private function maskJsCommentsAndStrings(string $code, bool $maskStrings): string
    {
        $len = strlen($code);
        $out = '';
        $i = 0;
        $prevKind = 'op'; // 'op' means '/' can begin a regex literal

        while ($i < $len) {
            $ch = $code[$i];
            $next = $i + 1 < $len ? $code[$i + 1] : '';

            // Line comment // ...
            if ($ch === '/' && $next === '/') {
                while ($i < $len && $code[$i] !== "\n") {
                    $out .= ' ';
                    $i++;
                }
                continue;
            }

            // Block comment /* ... */
            if ($ch === '/' && $next === '*') {
                $out .= '  ';
                $i += 2;
                while ($i < $len) {
                    if ($code[$i] === '*' && $i + 1 < $len && $code[$i + 1] === '/') {
                        $out .= '  ';
                        $i += 2;
                        break;
                    }
                    $out .= $code[$i] === "\n" ? "\n" : ' ';
                    $i++;
                }
                continue;
            }

            // String literals '...' and "..."
            if ($ch === '\'' || $ch === '"') {
                $quote = $ch;
                $out .= $maskStrings ? ' ' : $ch;
                $i++;
                while ($i < $len) {
                    $c = $code[$i];
                    if ($c === '\\' && $i + 1 < $len) {
                        $c2 = $code[$i + 1];
                        if ($maskStrings) {
                            $out .= ' ' . ($c2 === "\n" ? "\n" : ' ');
                        } else {
                            $out .= $c . $c2;
                        }
                        $i += 2;
                        continue;
                    }
                    if ($c === $quote) {
                        $out .= $maskStrings ? ' ' : $c;
                        $i++;
                        break;
                    }
                    $out .= ($maskStrings && $c !== "\n") ? ' ' : $c;
                    $i++;
                }
                $prevKind = 'val';
                continue;
            }

            // Template literal `...`
            if ($ch === '`') {
                $out .= $maskStrings ? ' ' : '`';
                $i++;
                while ($i < $len) {
                    $c = $code[$i];
                    if ($c === '\\' && $i + 1 < $len) {
                        $c2 = $code[$i + 1];
                        if ($maskStrings) {
                            $out .= ' ' . ($c2 === "\n" ? "\n" : ' ');
                        } else {
                            $out .= $c . $c2;
                        }
                        $i += 2;
                        continue;
                    }
                    if ($c === '`') {
                        $out .= $maskStrings ? ' ' : '`';
                        $i++;
                        break;
                    }
                    $out .= ($maskStrings && $c !== "\n") ? ' ' : $c;
                    $i++;
                }
                $prevKind = 'val';
                continue;
            }

            // Regex literal /.../flags (only when '/' appears in expression-start position)
            if ($ch === '/' && $prevKind === 'op') {
                $j = $i + 1;
                $inClass = false;
                $closed = false;
                while ($j < $len) {
                    $rc = $code[$j];
                    if ($rc === "\n") {
                        break;
                    }
                    if ($rc === '\\' && $j + 1 < $len && $code[$j + 1] !== "\n") {
                        $j += 2;
                        continue;
                    }
                    if ($rc === '[') {
                        $inClass = true;
                    } elseif ($rc === ']') {
                        $inClass = false;
                    } elseif ($rc === '/' && !$inClass) {
                        $j++;
                        while ($j < $len && ctype_alpha($code[$j])) {
                            $j++;
                        }
                        $closed = true;
                        break;
                    }
                    $j++;
                }
                if ($closed && $j > $i + 2) {
                    $out .= substr($code, $i, $j - $i);
                    $i = $j;
                    $prevKind = 'val';
                    continue;
                }
            }

            // Identifier / keyword
            if (ctype_alpha($ch) || $ch === '_' || $ch === '$') {
                $start = $i;
                $i++;
                while ($i < $len && (ctype_alnum($code[$i]) || $code[$i] === '_' || $code[$i] === '$')) {
                    $i++;
                }
                $word = substr($code, $start, $i - $start);
                $out .= $word;
                $prevKind = in_array($word, ['return', 'throw', 'case', 'in', 'of', 'typeof', 'void', 'delete', 'new', 'else', 'do', 'yield', 'await'], true)
                    ? 'op'
                    : 'val';
                continue;
            }

            if (ctype_digit($ch)) {
                $out .= $ch;
                $i++;
                $prevKind = 'val';
                continue;
            }

            $out .= $ch;
            $i++;
            if (!ctype_space($ch)) {
                $prevKind = ($ch === ')' || $ch === ']') ? 'val' : 'op';
            }
        }

        return $out;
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
