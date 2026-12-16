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
        return Category::PhpLaravel;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::High;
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
            $tainted = $scope['taintedVars'];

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
                    $unsafe = $this->findUnsafeOutputPart($expr, $tainted, $context);
                    if ($unsafe !== null) {
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('Unescaped output via echo/print renders %s directly into HTML (%s XSS).', $unsafe['label'], $unsafe['kind']),
                            remediation: 'Escape all dynamic HTML output with htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, "UTF-8") or Blade {{ ... }} escaping. Never rely on strip_tags() for XSS defense.',
                            line: $line,
                            snippet: $lineText,
                            severity: Severity::High,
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
                        target: $target,
                        description: 'htmlspecialchars()/htmlentities() inside an href/src attribute does NOT block "javascript:" URI XSS.',
                        remediation: 'Validate the URL scheme strictly with parse_url($url, PHP_URL_SCHEME) allowing only "http" or "https" before rendering it inside href/src.',
                        line: $line,
                        snippet: $lineText,
                        severity: Severity::Medium,
                    );
                }
            }

            // 2. new HtmlString($dynamic) — bypasses Blade {{ ... }} auto-escaping!
            foreach ($finder->findInstanceOf($stmts, New_::class) as $newNode) {
                if (!$newNode->class instanceof Name) {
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
                    target: $target,
                    description: 'new HtmlString() wraps a dynamic/unsanitized expression as raw HTML, bypassing Blade {{ ... }} escaping (XSS risk).',
                    remediation: 'Pass plain strings to Blade {{ ... }} instead of HtmlString, or sanitize with HTMLPurifier (Purifier::clean) before wrapping in HtmlString.',
                    line: $line,
                    snippet: $target->lineAt($line),
                    severity: Severity::High,
                );
            }

            // 3. Function calls: printf/vprintf XSS, strip_tags() allowlist, and decoding AFTER escaping/sanitizing
            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                if (!$call->name instanceof Name) {
                    continue;
                }
                $fn = strtolower($call->name->toString());
                $args = $call->getArgs();
                $line = $call->getStartLine();

                // 3a. printf / vprintf outputting unescaped tainted or HTML-embedded values
                if (in_array($fn, ['printf', 'vprintf'], true) && $args !== []) {
                    $fmtExpr = $args[0]->value;
                    $fmtSrc = $context->taintAnalyzer->taintSource($fmtExpr, $tainted);
                    if ($fmtSrc !== null) {
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('%s() uses a format string derived from untrusted input (%s) (XSS / format string risk).', $fn, $fmtSrc),
                            remediation: 'Use a static format string and HTML-escape every string argument with htmlspecialchars($val, ENT_QUOTES, "UTF-8").',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: Severity::High,
                        );
                        continue;
                    }

                    $fmtStr = $fmtExpr instanceof String_ ? $fmtExpr->value : '';
                    $hasHtml = preg_match('#<[a-z!/]#i', $fmtStr) === 1;
                    // Extract positional format specifiers (ignoring literal %%) so %d/%f/%u/%i args are treated as numeric-safe
                    preg_match_all('/%(?!%)(?:[0-9]+\$)?[-+ 0\'#]*(?:[0-9]+)?(?:\.[0-9]+)?([bcdeEfFgGhHosuxX])/', $fmtStr, $specMatches);
                    $specifiers = $specMatches[1] ?? [];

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
                            $unsafe = $this->findUnsafeOutputPart($valExpr, $tainted, $context);
                            if ($unsafe !== null || ($hasHtml && !$valExpr instanceof String_)) {
                                $findings[] = $this->finding(
                                    target: $target,
                                    description: sprintf('%s() prints unescaped %s directly into HTML output (XSS risk).', $fn, $unsafe !== null ? $unsafe['label'] : 'dynamic value'),
                                    remediation: 'Escape all string arguments with htmlspecialchars($val, ENT_QUOTES | ENT_SUBSTITUTE, "UTF-8") before passing to printf()/vprintf().',
                                    line: $line,
                                    snippet: $target->lineAt($line),
                                    severity: Severity::High,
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
                        target: $target,
                        description: 'strip_tags() with an allowed-tags list does NOT strip dangerous HTML attributes (such as onerror, onclick, or href="javascript:") and fails to prevent XSS.',
                        remediation: 'Use a proper HTML sanitizer library such as HTMLPurifier (Purifier::clean) or escape as plain text with htmlspecialchars().',
                        line: $line,
                        snippet: $target->lineAt($line),
                        severity: Severity::Medium,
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
                        && $context->taintAnalyzer->taintSource($inner, $tainted) !== null;

                    if ($decodesEscaped || $isHtmlSpecialCharsDecodeOnTainted) {
                        // Ensure this decode call is NOT safely wrapped inside an outer htmlspecialchars()/e() on the same line
                        $lineText = (string) $target->lineAt($line);
                        if (preg_match('/\b(?:htmlspecialchars|htmlentities|e)\s*\(\s*' . preg_quote($fn, '/') . '\s*\(/i', $lineText) === 1) {
                            continue;
                        }
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('%s() decodes entities/encoding AFTER escaping or sanitizing, re-introducing executable HTML/XSS payloads.', $fn),
                            remediation: 'Always decode input BEFORE validating/sanitizing/escaping—never decode after htmlspecialchars(), e(), or HTMLPurifier.',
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
     * @param array<string, string> $tainted
     * @return array{label: string, kind: string}|null
     */
    private function findUnsafeOutputPart(Expr $expr, array $tainted, ScanContext $context): ?array
    {
        if ($context->taintAnalyzer->isHtmlEscaped($expr)) {
            return null;
        }

        if ($expr instanceof Concat) {
            return $this->findUnsafeOutputPart($expr->left, $tainted, $context)
                ?? $this->findUnsafeOutputPart($expr->right, $tainted, $context);
        }

        if ($expr instanceof InterpolatedString) {
            foreach ($expr->parts as $part) {
                if ($part instanceof Expr) {
                    $found = $this->findUnsafeOutputPart($part, $tainted, $context);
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

        $src = $context->taintAnalyzer->taintSource($expr, $tainted);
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
        $content = $target->content;

        // 1. href="{{ $obj->website }}" / src="{{ $url }}"
        if (preg_match_all('/\b(?:href|src|formaction)\s*=\s*["\']\s*\{\{\s*([^}]+)\s*\}\}\s*["\']/i', $content, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $match) {
                $expr = trim($match[1][0]);
                if (preg_match('/^(?:route|url|asset|action|mix|secure_url|secure_asset)\s*\(/i', $expr) === 1) {
                    continue;
                }
                if (preg_match('/\$(?:[a-zA-Z_]\w*(?:->\w+)?)/', $expr) !== 1) {
                    continue;
                }
                $line = $target->lineFromOffset((int) $match[0][1]);
                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('Blade expression "{{ %s }}" is placed directly in a URL attribute (href/src). HTML escaping does NOT block "javascript:" URI XSS.', $expr),
                    remediation: 'Validate the URL scheme strictly (allow only https:// or http:// via parse_url()) before rendering it in href or src attributes.',
                    line: $line,
                    snippet: $target->lineAt($line) ?? $match[0][0],
                    severity: Severity::Medium,
                );
            }
        }

        // 2. Unquoted HTML attributes with Blade output: <div data-bio={{ $user->bio }}>
        if (preg_match_all('/<[a-zA-Z][^>]*?\s[a-zA-Z_:][\w:.-]*\s*=\s*\{\{\s*([^}]+)\s*\}\}/i', $content, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $match) {
                $line = $target->lineFromOffset((int) $match[0][1]);
                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('Unquoted HTML attribute contains Blade interpolation "{{ %s }}". Spaces or event handlers break out of unquoted attributes even with HTML escaping.', trim($match[1][0])),
                    remediation: 'Always enclose dynamic HTML attribute values in double quotes: data-attr="{{ $value }}".',
                    line: $line,
                    snippet: $target->lineAt($line) ?? $match[0][0],
                    severity: Severity::High,
                );
            }
        }

        // 3. Blade {{ ... }} inside inline JS event handlers
        if (preg_match_all('/\bon[a-z]+\s*=\s*(?:"[^"]*\{\{\s*([^}]+)\s*\}\}[^"]*"|\'[^\']*\{\{\s*([^}]+)\s*\}\}[^\']*\')/i', $content, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $match) {
                $expr = trim(($match[1][0] ?? '') !== '' ? $match[1][0] : ($match[2][0] ?? ''));
                $line = $target->lineFromOffset((int) $match[0][1]);
                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('Blade HTML escaping "{{ %s }}" inside an inline JavaScript event handler does not safely escape JS string delimiters or backslashes (XSS).', $expr),
                    remediation: 'Pass data via quoted data-* attributes and bind event listeners in JS, or use @js($value) / Js::from($value).',
                    line: $line,
                    snippet: $target->lineAt($line) ?? $match[0][0],
                    severity: Severity::High,
                );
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
                    target: $target,
                    description: sprintf('Blade "{{ new HtmlString(%s) }}" bypasses Blade HTML auto-escaping (XSS risk).', $inner),
                    remediation: 'Render plain text with {{ ... }} or sanitize with HTMLPurifier before wrapping in HtmlString.',
                    line: $line,
                    snippet: $match[0][0],
                    severity: Severity::High,
                );
            }
        }

        return $findings;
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
