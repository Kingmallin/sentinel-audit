<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\ArrayDimFetch;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\BinaryOp\Concat;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\New_;
use PhpParser\Node\Expr\Print_;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\InterpolatedString;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\Echo_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Parsers\TaintState;

/**
 * Detects reflected & stored XSS in PHP and Blade:
 *  - echo / print / printf / vprintf rendering unescaped user or stored DB data
 *  - new HtmlString($dynamic) bypassing Blade auto-escaping
 *  - Decoding (html_entity_decode / htmlspecialchars_decode / urldecode) AFTER escaping or sanitizing
 *  - strip_tags() with an allowed-tags list (retains onclick/onerror/javascript: attributes)
 *  - Dangerous Blade contexts (javascript: href interpolation, unquoted attributes, {{ }} inside JS event handlers)
 */
final class PhpXssRule extends AbstractRule
{
    private const UNTRUSTED_ROW_KEYS = [
        'body', 'comment', 'message', 'content', 'bio', 'description', 'html', 'note', 'notes', 'text', 'bio_html',
    ];

    private const ESCAPE_OR_SANITIZE_FUNCS = [
        'htmlspecialchars', 'htmlentities', 'e', 'strip_tags', 'clean', 'sanitize',
    ];

    private const DECODE_FUNCS = [
        'html_entity_decode', 'htmlspecialchars_decode', 'urldecode', 'rawurldecode',
    ];

    public function id(): string
    {
        return 'PHP_XSS_OUTPUT';
    }

    public function title(): string
    {
        return 'Reflected/stored XSS output (echo/printf/HtmlString/decode-after-escape/Blade context)';
    }

    public function description(): string
    {
        return 'Flags unescaped echo/print/printf output, new HtmlString($dynamic), decoding after escaping/sanitizing, strip_tags() allowlists, unquoted Blade attributes, javascript: href interpolation, and {{ }} inside JS event handlers.';
    }

    public function category(): Category
    {
        return Category::phpLaravel();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::high();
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
        return in_array($target->language, ['php', 'blade'], true);
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        if ($target->language === 'blade') {
            return $this->analyzeBladeContexts($target);
        }

        return $this->analyzePhp($target, $context);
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

            // Track local variables that were escaped/sanitized earlier in this scope
            $escapedVars = [];
            foreach ($finder->findInstanceOf($stmts, Assign::class) as $assign) {
                if ($assign->var instanceof Variable && is_string($assign->var->name)) {
                    if ($this->isEscapeOrSanitizeCall($assign->expr)) {
                        $escapedVars[$assign->var->name] = true;
                    }
                }
            }

            // 1. echo / print of unescaped tainted input, raw stored DB fields, OR htmlspecialchars() inside href/src (does not stop javascript: links!)
            $scopeText = $this->scopeSlice($target, $scope['node']);
            $hasUrlSchemeCheck = preg_match('/PHP_URL_SCHEME|parse_url\s*\([^)]+\).*https?|preg_match\s*\([^)]*https?\??:/i', $scopeText) === 1;

            foreach ($finder->find($stmts, static fn (Node $n): bool => $n instanceof Echo_ || $n instanceof Print_) as $outNode) {
                $exprs = $outNode instanceof Echo_ ? $outNode->exprs : [$outNode->expr];
                $line = $outNode->getStartLine();
                $lineText = (string) $target->lineAt($line);

                $flagged = false;
                foreach ($exprs as $expr) {
                    $unsafe = $this->findUnsafeOutputPart($expr, $scope, $context);
                    if ($unsafe !== null) {
                        $findings[] = $this->finding(
                            $target,
                            sprintf('Unescaped output via echo/print renders %s directly into HTML (%s XSS).', $unsafe['label'], $unsafe['kind']),
                            'Escape all dynamic HTML output with htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, "UTF-8") or Blade {{ ... }} escaping. Never rely on strip_tags() for XSS defense.',
                            $line,
                            $lineText,
                            Severity::high(),
                        );
                        $flagged = true;
                        break;
                    }
                }

                // Plain PHP: echo '<a href="' . htmlspecialchars($url) . '">' — htmlspecialchars does NOT stop javascript: URLs!
                if (
                    !$flagged
                    && !$hasUrlSchemeCheck
                    && preg_match('/\b(?:href|src|formaction)\s*=\s*["\']\s*[\'"]\s*\.\s*(?:htmlspecialchars|htmlentities|e)\s*\(/i', $lineText) === 1
                ) {
                    $findings[] = $this->finding(
                        $target,
                        'htmlspecialchars()/htmlentities() inside an href/src attribute does NOT block "javascript:" URI XSS.',
                        'Validate the URL scheme strictly with parse_url($url, PHP_URL_SCHEME) allowing only "http" or "https" before rendering it inside href/src.',
                        $line,
                        $lineText,
                        Severity::medium(),
                    );
                }
            }

            // 2. new HtmlString($dynamic) — bypasses Blade {{ ... }} auto-escaping!
            foreach ($finder->findInstanceOf($stmts, New_::class) as $newNode) {
                if (!$newNode->class instanceof Name) {
                    continue;
                }
                if (method_exists($newNode, 'isFirstClassCallable') && $newNode->isFirstClassCallable()) {
                    continue;
                }
                if (strtolower($newNode->class->getLast()) !== 'htmlstring') {
                    continue;
                }
                $args = $newNode->getArgs();
                if ($args === []) {
                    continue;
                }
                $firstArg = $args[0]->value;
                if ($context->taintAnalyzer->isHtmlEscaped($firstArg)) {
                    continue;
                }
                $line = $newNode->getStartLine();
                $findings[] = $this->finding(
                    $target,
                    'new HtmlString() wraps a dynamic/unsanitized expression as raw HTML, bypassing Blade {{ ... }} escaping (XSS risk).',
                    'Pass plain strings to Blade {{ ... }} instead of HtmlString, or sanitize with HTMLPurifier (Purifier::clean) before wrapping in HtmlString.',
                    $line,
                    $target->lineAt($line),
                    Severity::high(),
                );
            }

            // 3. Function calls: printf/vprintf XSS, strip_tags() allowlist, and decoding AFTER escaping/sanitizing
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

                // 3a. printf / vprintf outputting unescaped tainted or HTML-embedded values
                if (in_array($fn, ['printf', 'vprintf'], true) && $args !== []) {
                    $fmtExpr = $args[0]->value;
                    $fmtSrc = $context->taintAnalyzer->taintSourceForScope($fmtExpr, $scope, TaintState::HTML);
                    if ($fmtSrc !== null) {
                        $findings[] = $this->finding(
                            $target,
                            sprintf('%s() uses a format string derived from untrusted input (%s) (XSS / format string risk).', $fn, $fmtSrc),
                            'Use a static format string and HTML-escape every string argument with htmlspecialchars($val, ENT_QUOTES, "UTF-8").',
                            $line,
                            $target->lineAt($line),
                            Severity::high(),
                        );
                        continue;
                    }

                    $fmtStr = $fmtExpr instanceof String_ ? $fmtExpr->value : '';
                    $hasHtml = preg_match('#<[a-z!/]#i', $fmtStr) === 1;
                    // Extract positional format specifiers (skipping literal %% pairs) so %d/%f/%u/%i args are treated as numeric-safe
                    preg_match_all('/%%|%(?:[0-9]+\$)?[-+ 0\'#]*(?:[0-9]+)?(?:\.[0-9]+)?([bcdeEfFgGhHosuxX])/', $fmtStr, $specMatches);
                    $specifiers = array_values(array_filter(
                        $specMatches[1] ?? [],
                        static function (string $s): bool {
                            return $s !== '';
                        }
                    ));

                    if (count($args) >= 2) {
                        $valueArgs = array_slice($args, 1);
                        if ($fn === 'vprintf' && $valueArgs[0]->value instanceof Expr\Array_) {
                            $valueArgs = array_map(static fn ($item) => $item->value, $valueArgs[0]->value->items);
                        } else {
                            $valueArgs = array_map(static fn ($a) => $a->value, $valueArgs);
                        }

                        foreach ($valueArgs as $idx => $valExpr) {
                            $spec = strtolower($specifiers[$idx] ?? 's');
                            if (in_array($spec, ['d', 'u', 'i', 'f', 'e', 'g', 'x', 'o', 'b'], true)) {
                                continue;
                            }
                            if ($context->taintAnalyzer->isHtmlEscaped($valExpr)) {
                                continue;
                            }
                            $unsafe = $this->findUnsafeOutputPart($valExpr, $scope, $context);
                            if ($unsafe !== null || ($hasHtml && !$valExpr instanceof String_)) {
                                $findings[] = $this->finding(
                                    $target,
                                    sprintf('%s() prints unescaped %s directly into HTML output (XSS risk).', $fn, $unsafe !== null ? $unsafe['label'] : 'dynamic value'),
                                    'Escape all string arguments with htmlspecialchars($val, ENT_QUOTES | ENT_SUBSTITUTE, "UTF-8") before passing to printf()/vprintf().',
                                    $line,
                                    $target->lineAt($line),
                                    Severity::high(),
                                );
                                break;
                            }
                        }
                    }
                    continue;
                }

                // 3b. strip_tags($input, '<a><b><img>')
                if ($fn === 'strip_tags' && count($args) >= 2) {
                    $findings[] = $this->finding(
                        $target,
                        'strip_tags() with an allowed-tags list does NOT strip dangerous HTML attributes (such as onerror, onclick, or href="javascript:") and fails to prevent XSS.',
                        'Use a proper HTML sanitizer library such as HTMLPurifier (Purifier::clean) or escape as plain text with htmlspecialchars().',
                        $line,
                        $target->lineAt($line),
                        Severity::medium(),
                    );
                    continue;
                }

                // 3c. Decoding AFTER escaping or sanitizing (html_entity_decode(e($x)), htmlspecialchars_decode($safe), urldecode($escaped))
                if (in_array($fn, self::DECODE_FUNCS, true) && $args !== []) {
                    $inner = $args[0]->value;
                    $decodesEscaped = $this->isEscapeOrSanitizeCall($inner)
                        || ($inner instanceof Variable && is_string($inner->name) && isset($escapedVars[$inner->name]));

                    // Also flag bare htmlspecialchars_decode() on tainted input unless wrapped in an outer htmlspecialchars()
                    $isHtmlSpecialCharsDecodeOnTainted = $fn === 'htmlspecialchars_decode'
                        && $context->taintAnalyzer->taintSourceForScope($inner, $scope, TaintState::HTML) !== null;

                    if ($decodesEscaped || $isHtmlSpecialCharsDecodeOnTainted) {
                        // Ensure this decode call is NOT safely wrapped inside an outer htmlspecialchars()/e() on the same line
                        $lineText = (string) $target->lineAt($line);
                        if (preg_match('/\b(?:htmlspecialchars|htmlentities|e)\s*\(\s*' . preg_quote($fn, '/') . '\s*\(/i', $lineText) === 1) {
                            continue;
                        }
                        $findings[] = $this->finding(
                            $target,
                            sprintf('%s() decodes entities/encoding AFTER escaping or sanitizing, re-introducing executable HTML/XSS payloads.', $fn),
                            'Always decode input BEFORE validating/sanitizing/escaping—never decode after htmlspecialchars(), e(), or HTMLPurifier.',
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

    private function isEscapeOrSanitizeCall(Expr $expr): bool
    {
        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            return in_array(strtolower($expr->name->toString()), self::ESCAPE_OR_SANITIZE_FUNCS, true);
        }
        if ($expr instanceof Expr\StaticCall && $expr->class instanceof Name && $expr->name instanceof Node\Identifier) {
            $cls = strtolower($expr->class->getLast());
            $m = strtolower($expr->name->toString());

            return ($cls === 'purifier' && $m === 'clean') || str_contains($m, 'sanitize');
        }

        return false;
    }

    /**
     * @param array<string, mixed> $scope
     * @return array{label: string, kind: string}|null
     */
    private function findUnsafeOutputPart(Expr $expr, array $scope, ScanContext $context): ?array
    {
        if ($context->taintAnalyzer->isHtmlEscaped($expr)) {
            return null;
        }

        if ($expr instanceof Concat) {
            return $this->findUnsafeOutputPart($expr->left, $scope, $context)
                ?? $this->findUnsafeOutputPart($expr->right, $scope, $context);
        }

        if ($expr instanceof InterpolatedString) {
            foreach ($expr->parts as $part) {
                if ($part instanceof Expr) {
                    $found = $this->findUnsafeOutputPart($part, $scope, $context);
                    if ($found !== null) {
                        return $found;
                    }
                }
            }

            return null;
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name && strtolower($expr->name->toString()) === 'json_encode') {
            return null;
        }

        $src = $context->taintAnalyzer->taintSourceForScope($expr, $scope, TaintState::HTML);
        if ($src !== null) {
            return ['label' => 'untrusted input (' . $src . ')', 'kind' => 'reflected'];
        }

        if ($expr instanceof ArrayDimFetch && $expr->dim instanceof String_) {
            $key = strtolower($expr->dim->value);
            if (in_array($key, self::UNTRUSTED_ROW_KEYS, true)) {
                return ['label' => sprintf('stored field ["%s"]', $expr->dim->value), 'kind' => 'stored'];
            }
        }

        return null;
    }

    /**
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeBladeContexts(ScanTarget $target): array
    {
        $findings = [];
        $content = $this->maskBladeCommentsPreservingLines($target->content);

        // 1. href="{{ $obj->website }}" / src="{{ $url }}" / formaction="{{ $url }}"
        if (preg_match_all('/\b(href|src|formaction)\s*=\s*["\']\s*\{\{\s*([^}]+)\s*\}\}\s*["\']/i', $content, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $match) {
                $attrName = strtolower($match[1][0]);
                $attrOffset = (int) $match[1][1];
                $expr = trim($match[2][0]);
                $exprOffset = (int) $match[2][1];

                if ($this->isSafeBladeUrlExpr($expr)) {
                    continue;
                }
                if (preg_match('/\$(?:[a-zA-Z_]\w*(?:->\w+)?)/', $expr) !== 1) {
                    continue;
                }

                $tagInfo = $this->extractEnclosingHtmlTag($content, $attrOffset);
                if ($tagInfo !== null) {
                    $tagName = $tagInfo['tag'];
                    // Browsers do NOT execute javascript: URIs in <img>, <source>, <video>, <audio>, <track> src/poster,
                    // nor in <link rel="canonical|icon|shortcut icon|apple-touch-icon|stylesheet|preload|alternate" href="...">
                    if ($attrName === 'src' && in_array($tagName, ['img', 'source', 'video', 'audio', 'track'], true)) {
                        continue;
                    }
                    if ($attrName === 'href' && $tagName === 'link' && $this->isSafeLinkTag($tagInfo['text'])) {
                        continue;
                    }
                }

                $line = $target->lineFromOffset($exprOffset);
                $findings[] = $this->finding(
                    $target,
                    sprintf('Blade expression "{{ %s }}" is placed directly in a URL attribute (%s). HTML escaping does NOT block "javascript:" URI XSS.', $expr, $attrName),
                    'Validate the URL scheme strictly (allow only https:// or http:// via parse_url()) before rendering it in href or src attributes.',
                    $line,
                    $target->lineAt($line) ?? $match[0][0],
                    Severity::medium(),
                );
            }
        }

        // 2. Unquoted HTML attributes with Blade output: <div data-bio={{ $user->bio }}>
        if (preg_match_all('/(?<=[\s])([a-zA-Z_:][\w:.-]*)\s*=\s*\{\{\s*([^}]+)\s*\}\}/i', $content, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $match) {
                $attrOffset = (int) $match[1][1];
                $tagInfo = $this->extractEnclosingHtmlTag($content, $attrOffset);
                if ($tagInfo === null || $tagInfo['inQuotes']) {
                    continue;
                }
                $line = $target->lineFromOffset($attrOffset);
                $findings[] = $this->finding(
                    $target,
                    sprintf('Unquoted HTML attribute contains Blade interpolation "{{ %s }}". Spaces or event handlers break out of unquoted attributes even with HTML escaping.', trim($match[2][0])),
                    'Always enclose dynamic HTML attribute values in double quotes: data-attr="{{ $value }}".',
                    $line,
                    $target->lineAt($line) ?? $match[0][0],
                    Severity::high(),
                );
            }
        }

        // 3. Blade {{ ... }} inside inline JS event handlers
        $eventAttrPattern = '/\b(on[a-z]+)\s*=\s*(?:"((?:[^"{}]|\{\{[^}]*\}\}|\{(?!\{)|\}(?!\}))*)"|\'((?:[^\'{}]|\{\{[^}]*\}\}|\{(?!\{)|\}(?!\}))*)\')/i';
        if (preg_match_all($eventAttrPattern, $content, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $match) {
                $attrName = strtolower($match[1][0]);
                $attrOffset = (int) $match[1][1];
                if (in_array($attrName, ['one', 'only', 'once', 'online', 'ongoing', 'onboard', 'onward', 'onto', 'onpage'], true)) {
                    continue;
                }

                $tagInfo = $this->extractEnclosingHtmlTag($content, $attrOffset);
                if ($tagInfo === null || $tagInfo['inQuotes']) {
                    continue;
                }

                $hasDouble = isset($match[2]) && $match[2][1] !== -1;
                $attrVal = $hasDouble ? $match[2][0] : ($match[3][0] ?? '');
                $attrValOffset = $hasDouble ? (int) $match[2][1] : (int) ($match[3][1] ?? $attrOffset);
                if ($attrVal === '' || !str_contains($attrVal, '{{')) {
                    continue;
                }

                if (preg_match_all('/\{\{\s*([^}]+)\s*\}\}/', $attrVal, $innerMatches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                    foreach ($innerMatches as $innerMatch) {
                        $expr = trim($innerMatch[1][0]);
                        if ($this->isSafeEventHandlerExpr($expr)) {
                            continue;
                        }
                        $line = $target->lineFromOffset($attrValOffset + (int) $innerMatch[0][1]);
                        $findings[] = $this->finding(
                            $target,
                            sprintf('Blade HTML escaping "{{ %s }}" inside an inline JavaScript event handler does not safely escape JS string delimiters or backslashes (XSS).', $expr),
                            'Pass data via quoted data-* attributes and bind event listeners in JS, or use @js($value) / Js::from($value).',
                            $line,
                            $target->lineAt($line) ?? $innerMatch[0][0],
                            Severity::high(),
                        );
                        break;
                    }
                }
            }
        }

        // 4. Blade {{ new HtmlString(...) }}
        if (preg_match_all('/\{\{\s*new\s+(?:\\\\Illuminate\\\\Support\\\\)?HtmlString\s*\(([^)]+)\)\s*\}\}/i', $content, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $match) {
                $inner = trim($match[1][0]);
                if (preg_match('/^[\'"][^"\']*[\'"]$/', $inner) === 1 || preg_match('/Purifier::clean|htmlspecialchars|\be\s*\(/i', $inner) === 1) {
                    continue;
                }
                $line = $target->lineFromOffset((int) $match[0][1]);
                $findings[] = $this->finding(
                    $target,
                    sprintf('Blade "{{ new HtmlString(%s) }}" bypasses Blade HTML auto-escaping (XSS risk).', $inner),
                    'Render plain text with {{ ... }} or sanitize with HTMLPurifier before wrapping in HtmlString.',
                    $line,
                    $match[0][0],
                    Severity::high(),
                );
            }
        }

        return $findings;
    }

    /**
     * Replaces Blade comments (`{{-- ... --}}`) with spaces while preserving newlines
     * so byte offsets and line numbers remain identical.
     */
    private function maskBladeCommentsPreservingLines(string $content): string
    {
        if (!str_contains($content, '{{--')) {
            return $content;
        }

        return (string) preg_replace_callback('/\{\{--.*?--\}\}/s', static function (array $m): string {
            return (string) preg_replace('/[^\r\n]/', ' ', $m[0]);
        }, $content);
    }

    /**
     * Locates the enclosing HTML opening tag `<tagName ...>` containing byte offset `$offset`,
     * skipping over Blade `{{ ... }}` blocks and PHP `->`/`=>` arrows, and reports whether
     * `$offset` sits inside a quoted attribute value.
     *
     * @return array{tag: string, text: string, start: int, inQuotes: bool}|null
     */
    private function extractEnclosingHtmlTag(string $content, int $offset): ?array
    {
        $len = strlen($content);
        if ($offset <= 0 || $offset >= $len) {
            return null;
        }

        $minScan = max(0, $offset - 2500);
        $tagStart = null;
        $i = $offset - 1;

        while ($i >= $minScan) {
            $ch = $content[$i];

            if ($ch === '}' && $i > $minScan && $content[$i - 1] === '}') {
                $openPos = strrpos(substr($content, $minScan, $i - $minScan), '{{');
                if ($openPos !== false) {
                    $i = $minScan + $openPos - 1;
                    continue;
                }
            }

            if ($ch === '>') {
                if ($i > 0 && ($content[$i - 1] === '-' || $content[$i - 1] === '=')) {
                    $i -= 2;
                    continue;
                }

                return null;
            }

            if ($ch === '<') {
                if ($i + 1 < $len && ctype_alpha($content[$i + 1])) {
                    $tagStart = $i;
                    break;
                }

                return null;
            }

            $i--;
        }

        if ($tagStart === null) {
            return null;
        }

        $headerSlice = substr($content, $tagStart, 64);
        if (preg_match('/^<([a-zA-Z][a-zA-Z0-9:_-]*)(?=[\s\/>])/', $headerSlice, $tm) !== 1) {
            return null;
        }

        // Scan forward from tagStart to find both quote state at $offset and the closing `>` of the opening tag
        $maxScan = min($len, $tagStart + 4000);
        $quote = null;
        $inQuotesAtOffset = false;
        $tagEnd = $maxScan;
        $j = $tagStart + 1;

        while ($j < $maxScan) {
            if ($j === $offset) {
                $inQuotesAtOffset = ($quote !== null);
            }

            $c = $content[$j];

            if ($c === '{' && $j + 1 < $maxScan && ($content[$j + 1] === '{' || $content[$j + 1] === '!')) {
                $closeSeq = $content[$j + 1] === '{' ? '}}' : '!!}';
                $closePos = strpos($content, $closeSeq, $j + 2);
                if ($closePos !== false && $closePos < $maxScan) {
                    if ($offset > $j && $offset <= $closePos) {
                        $inQuotesAtOffset = ($quote !== null);
                    }
                    $j = $closePos + strlen($closeSeq);
                    continue;
                }
            }

            if ($quote !== null) {
                if ($c === '\\' && $j + 1 < $maxScan) {
                    $j += 2;
                    continue;
                }
                if ($c === $quote) {
                    $quote = null;
                }
                $j++;
                continue;
            }

            if ($c === '"' || $c === "'") {
                $quote = $c;
                $j++;
                continue;
            }

            if (($c === '-' || $c === '=') && $j + 1 < $maxScan && $content[$j + 1] === '>') {
                $j += 2;
                continue;
            }

            if ($c === '>') {
                $tagEnd = $j + 1;
                break;
            }

            $j++;
        }

        if ($offset >= $tagEnd) {
            return null;
        }

        return [
            'tag' => strtolower($tm[1]),
            'text' => substr($content, $tagStart, $tagEnd - $tagStart),
            'start' => $tagStart,
            'inQuotes' => $inQuotesAtOffset,
        ];
    }

    private function isSafeLinkTag(string $tagText): bool
    {
        if (preg_match('/\brel\s*=\s*(?:"([^"]+)"|\'([^\']+)\'|([^\s>]+))/i', $tagText, $m) !== 1) {
            return false;
        }
        $raw = ($m[1] ?? '') !== '' ? $m[1] : (($m[2] ?? '') !== '' ? $m[2] : ($m[3] ?? ''));
        $rel = strtolower(trim((string) preg_replace('/\s+/', ' ', $raw)));

        $safeRels = [
            'canonical',
            'icon',
            'shortcut icon',
            'apple-touch-icon',
            'apple-touch-icon-precomposed',
            'stylesheet',
            'preload',
            'prefetch',
            'dns-prefetch',
            'preconnect',
            'alternate',
            'manifest',
            'mask-icon',
            'modulepreload',
            'prev',
            'next',
        ];

        return in_array($rel, $safeRels, true);
    }

    private function isSafeBladeUrlExpr(string $expr, int $depth = 0): bool
    {
        if ($depth > 4) {
            return false;
        }

        $trimmed = trim($expr);
        if ($trimmed === '') {
            return true;
        }

        // Static string literal without javascript:/vbscript:/data:
        if (preg_match('/^([\'"])((?:(?!\1).)*)\1$/s', $trimmed, $sm) === 1) {
            $lit = ltrim(strtolower($sm[2]));

            return !str_starts_with($lit, 'javascript:') && !str_starts_with($lit, 'vbscript:') && !str_starts_with($lit, 'data:');
        }

        // Hardcoded safe scheme/relative prefix concatenation (e.g. 'https://' . $domain, '/' . $slug, '#' . $id, 'mailto:' . $email)
        if (preg_match('/^[\'"](?:https?:\/\/|\/(?!\/)|#|mailto:|tel:)/i', $trimmed) === 1) {
            return true;
        }

        // Safe URL/asset helpers & facades
        if (preg_match('/^\\\\?(?:route|url|asset|action|mix|secure_url|secure_asset|config|vite_asset)\s*\(/i', $trimmed) === 1) {
            return true;
        }

        if (preg_match('/^(?:\\\\?[A-Za-z_\\\\]*\\\\)?(?:Storage|Vite|URL|Request|Route|Config)::(?:url|temporaryUrl|disk|asset|route|to|signedRoute|temporarySignedRoute|current|full|previous|fullUrl|fullUrlWithQuery|fullUrlWithoutQuery|root|get)\s*\(/i', $trimmed) === 1) {
            return true;
        }

        if (preg_match('/^\\\\?request\s*\(\s*\)\s*->\s*(?:url|fullUrl|fullUrlWithQuery|fullUrlWithoutQuery|root)\s*\(/i', $trimmed) === 1) {
            return true;
        }

        // Explicitly scheme-guarded with Str::startsWith(..., ['http://', 'https://']) or str_starts_with(..., 'http')
        if (
            preg_match('/\bStr::startsWith\s*\([^;]*[\'"]https?:\/\//i', $trimmed) === 1
            || preg_match('/\bstr_starts_with\s*\([^;]*[\'"]https?:\/\//i', $trimmed) === 1
        ) {
            return true;
        }

        // Ternary where BOTH output branches are safe URL expressions (e.g. $cond ? Storage::url($x) : asset('default.png'))
        $ternary = $this->splitTopLevelTernary($trimmed);
        if ($ternary !== null) {
            if ($this->isSafeBladeUrlExpr($ternary[0], $depth + 1) && $this->isSafeBladeUrlExpr($ternary[1], $depth + 1)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Splits a top-level PHP ternary `$cond ? $then : $else` into `[$then, $else]`,
     * ignoring `?` / `:` inside quotes, parentheses, brackets, `??`, `?:`, `?->`, and `::`.
     *
     * @return array{0: string, 1: string}|null
     */
    private function splitTopLevelTernary(string $expr): ?array
    {
        $len = strlen($expr);
        $paren = 0;
        $bracket = 0;
        $quote = null;
        $qPos = null;
        $colonPos = null;
        $nestedTernary = 0;

        for ($i = 0; $i < $len; $i++) {
            $ch = $expr[$i];

            if ($quote !== null) {
                if ($ch === '\\' && $i + 1 < $len) {
                    $i++;
                    continue;
                }
                if ($ch === $quote) {
                    $quote = null;
                }
                continue;
            }

            if ($ch === '"' || $ch === "'") {
                $quote = $ch;
                continue;
            }
            if ($ch === '(') {
                $paren++;
                continue;
            }
            if ($ch === ')') {
                $paren = max(0, $paren - 1);
                continue;
            }
            if ($ch === '[') {
                $bracket++;
                continue;
            }
            if ($ch === ']') {
                $bracket = max(0, $bracket - 1);
                continue;
            }

            if ($paren !== 0 || $bracket !== 0) {
                continue;
            }

            // Skip `::` static operator
            if ($ch === ':' && $i + 1 < $len && $expr[$i + 1] === ':') {
                $i++;
                continue;
            }
            // Skip `??` null-coalesce, `?:` elvis, and `?->` nullsafe operator
            if ($ch === '?') {
                if ($i + 1 < $len && ($expr[$i + 1] === '?' || $expr[$i + 1] === ':')) {
                    $i++;
                    continue;
                }
                if ($i + 2 < $len && $expr[$i + 1] === '-' && $expr[$i + 2] === '>') {
                    $i += 2;
                    continue;
                }
                if ($qPos === null) {
                    $qPos = $i;
                } else {
                    $nestedTernary++;
                }
                continue;
            }

            if ($ch === ':' && $qPos !== null) {
                if ($nestedTernary > 0) {
                    $nestedTernary--;
                    continue;
                }
                $colonPos = $i;
                break;
            }
        }

        if ($qPos === null || $colonPos === null) {
            return null;
        }

        return [
            substr($expr, $qPos + 1, $colonPos - $qPos - 1),
            substr($expr, $colonPos + 1),
        ];
    }

    private function isSafeEventHandlerExpr(string $expr): bool
    {
        $trimmed = trim($expr);
        if ($trimmed === '') {
            return true;
        }

        // Static asset('...') / secure_asset('...') / mix('...') / Vite::asset('...') calls with literal path
        if (preg_match('/^\\\\?(?:secure_)?(?:asset|mix)\s*\(\s*([\'"])[^\'\"\$]*\1(?:\s*,\s*(?:true|false))?\s*\)$/i', $trimmed) === 1) {
            return true;
        }
        if (preg_match('/^(?:\\\\?[A-Za-z_\\\\]*\\\\)?Vite::asset\s*\(\s*([\'"])[^\'\"\$]*\1\s*\)$/i', $trimmed) === 1) {
            return true;
        }

        // Safe numeric/boolean casts, functions, literals, and Blade $loop counters
        if (preg_match('/^\(\s*(?:int|integer|float|double|bool|boolean)\s*\)/i', $trimmed) === 1) {
            return true;
        }
        if (preg_match('/^\\\\?(?:intval|floatval|doubleval|abs|count|sizeof|floor|ceil|round)\s*\(/i', $trimmed) === 1) {
            return true;
        }
        if (preg_match('/^(?:\d+(?:\.\d+)?|true|false|null)$/i', $trimmed) === 1) {
            return true;
        }
        if (preg_match('/^\$loop->(?:index|iteration|remaining|count|depth|first|last|even|odd)$/i', $trimmed) === 1) {
            return true;
        }

        // Safe integer ID variables & properties ($id, $product_id, $item->id, $order->user_id, $row['id'])
        if (preg_match('/^\$(?:id|[a-zA-Z0-9_]+_id)$/', $trimmed) === 1) {
            return true;
        }
        if (preg_match('/^\$[a-zA-Z_]\w*(?:\??->[a-zA-Z_]\w*(?:\(\))?)*\??->(?:id|[a-zA-Z0-9_]+_id|getKey\(\))$/', $trimmed) === 1) {
            return true;
        }
        if (preg_match('/^\$[a-zA-Z_]\w*\[\s*[\'"](?:id|[a-zA-Z0-9_]+_id)[\'"]\s*\]$/', $trimmed) === 1) {
            return true;
        }

        return false;
    }

    private function scopeSlice(ScanTarget $target, ?Node $node): string
    {
        if ($node === null) {
            return $target->content;
        }
        $lines = $target->lines();
        $start = max(0, $node->getStartLine() - 1);
        $end = max($start, $node->getEndLine() - 1);

        return implode("\n", array_slice($lines, $start, $end - $start + 1));
    }
}
