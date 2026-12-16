<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\VueFrontend;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Detects unsafe HTML/DOM property rendering in Vue templates and render functions:
 *  - v-html="..." (unless the entire expression is a single safe sanitizer call)
 *  - :innerHTML / :inner-html / :outerHTML / :outer-html / .prop DOM bindings
 *  - :srcdoc / v-bind:srcdoc dynamic iframe HTML injection
 *  - v-bind="dynamicObject" attribute spreading (allows injecting innerHTML/onclick/href="javascript:")
 *  - h('div', { innerHTML: ... }) / createVNode(...) raw HTML / srcdoc props
 */
final class VueVHtmlXssRule extends AbstractRule
{
    private const SANITIZER_CALL_REGEX = '/^(?:DOMPurify\.sanitize|sanitizeHtml|sanitize|purify|xss)\s*\((.*)\)$/is';

    public function id(): string
    {
        return 'VUE_V_HTML_XSS';
    }

    public function title(): string
    {
        return 'Unsanitized Vue HTML/DOM property injection (v-html, :innerHTML, :srcdoc, v-bind spread, h())';
    }

    public function description(): string
    {
        return 'Detects v-html, :innerHTML/:outerHTML, :srcdoc, dynamic v-bind="object" attribute spreads, and innerHTML/srcdoc inside Vue h()/createVNode() render calls without full sanitization.';
    }

    public function category(): Category
    {
        return Category::VueFrontend;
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
        return in_array($target->language, ['vue', 'html', 'blade', 'javascript', 'typescript'], true) || $target->isLive();
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $findings = [];
        $template = null;
        $tplOffset = 0;
        $script = null;
        $scriptOffset = 0;

        if ($target->language === 'vue') {
            $doc = $context->vueParser->parse($target->content);
            $template = $doc->template;
            $tplOffset = $doc->templateStartLine - 1;
            $script = $doc->script;
            $scriptOffset = $doc->scriptStartLine - 1;
        } elseif (in_array($target->language, ['javascript', 'typescript'], true)) {
            $script = $target->content;
            $scriptOffset = 0;
        } else {
            $template = $target->content;
            $tplOffset = 0;
        }

        if ($template !== null) {
            // 1. v-html="..."
            if (preg_match_all('/\bv-html\s*=\s*(?:"([^"]*)"|\'([^\']*)\')/i', $template, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                foreach ($matches as $match) {
                    $expr = trim((isset($match[1][0]) && $match[1][0] !== '') ? $match[1][0] : ($match[2][0] ?? ''));
                    if ($this->isFullySanitized($expr)) {
                        continue;
                    }
                    $line = substr_count(substr($template, 0, (int) $match[0][1]), "\n") + 1 + $tplOffset;
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf('Vue directive v-html="%s" injects raw or partially unsanitized HTML into the DOM (XSS risk).', $expr),
                        remediation: 'Use mustache interpolation {{ ... }} instead of v-html, or pass the entire rendered string through DOMPurify.sanitize(...) with default safe configuration.',
                        line: $line,
                        snippet: $target->lineAt($line) ?? $match[0][0],
                    );
                }
            }

            // 2. :innerHTML / :inner-html / :outerHTML / :outer-html / v-bind:innerHTML / .prop bindings
            if (preg_match_all('/(?:v-bind:|:)(inner-?html|outer-?html)(?:\.[a-z]+)?\s*=\s*(?:"([^"]*)"|\'([^\']*)\')/i', $template, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                foreach ($matches as $match) {
                    $prop = $match[1][0];
                    $expr = trim((isset($match[2][0]) && $match[2][0] !== '') ? $match[2][0] : ($match[3][0] ?? ''));
                    if ($this->isFullySanitized($expr)) {
                        continue;
                    }
                    $line = substr_count(substr($template, 0, (int) $match[0][1]), "\n") + 1 + $tplOffset;
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf('Vue property binding :%s="%s" writes raw HTML directly to the DOM element (equivalent to v-html XSS).', $prop, $expr),
                        remediation: 'Bind plain text via {{ ... }} or :textContent, or wrap the entire value in DOMPurify.sanitize(...).',
                        line: $line,
                        snippet: $target->lineAt($line) ?? $match[0][0],
                    );
                }
            }

            // 3. :srcdoc / v-bind:srcdoc (iframe raw HTML injection)
            if (preg_match_all('/(?:v-bind:|:)srcdoc(?:\.[a-z]+)?\s*=\s*(?:"([^"]*)"|\'([^\']*)\')/i', $template, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                foreach ($matches as $match) {
                    $expr = trim((isset($match[1][0]) && $match[1][0] !== '') ? $match[1][0] : ($match[2][0] ?? ''));
                    if ($this->isFullySanitized($expr) || preg_match('/^[\'"][^"\']*[\'"]$/', $expr) === 1) {
                        continue;
                    }
                    $line = substr_count(substr($template, 0, (int) $match[0][1]), "\n") + 1 + $tplOffset;
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf('Dynamic iframe :srcdoc="%s" renders untrusted HTML inside an iframe (XSS risk unless strictly sandboxed without allow-same-origin).', $expr),
                        remediation: 'Avoid dynamic srcdoc with user data, or sanitize with DOMPurify and enforce sandbox="" (without allow-scripts or allow-same-origin).',
                        line: $line,
                        snippet: $target->lineAt($line) ?? $match[0][0],
                    );
                }
            }

            // 4. v-bind="dynamicObj" object attribute spread (can inject innerHTML, onclick, href="javascript:", srcdoc)
            if (preg_match_all('/\bv-bind\s*=\s*(?:"([^"]*)"|\'([^\']*)\')/i', $template, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                foreach ($matches as $match) {
                    $expr = trim((isset($match[1][0]) && $match[1][0] !== '') ? $match[1][0] : ($match[2][0] ?? ''));
                    // Skip static safe object literals like v-bind="{ id: 'foo', role: 'button' }"
                    if ($this->isSafeStaticObjectLiteral($expr)) {
                        continue;
                    }
                    // Flag dynamic v-bind spread (especially URL/query/attrs/props-driven objects)
                    if ($this->isDynamicOrUntrustedSpread($expr, $script ?? '')) {
                        $line = substr_count(substr($template, 0, (int) $match[0][1]), "\n") + 1 + $tplOffset;
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('Dynamic v-bind="%s" spreads arbitrary object keys as DOM attributes/properties, allowing attackers to inject innerHTML, href="javascript:", or event handlers.', $expr),
                            remediation: 'Bind only explicitly allowlisted attributes individually (e.g. :title="attrs.title" :class="attrs.class") instead of spreading untrusted objects with v-bind.',
                            line: $line,
                            snippet: $target->lineAt($line) ?? $match[0][0],
                            severity: Severity::High,
                        );
                    }
                }
            }
        }

        // 5. Vue render functions: h('div', { innerHTML: ..., outerHTML: ..., srcdoc: ... }) / createVNode(...)
        if ($script !== null && $script !== '') {
            $renderCallPattern = '/\b(?:h|createVNode)\s*\([^;{}]*\{[^{}]*(?:domProps\s*:\s*\{[^{}]*)?\b(innerHTML|outerHTML|srcdoc)\s*:\s*([^,}\n]+)/is';
            if (preg_match_all($renderCallPattern, $script, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                foreach ($matches as $match) {
                    $propName = $match[1][0];
                    $valExpr = trim($match[2][0]);
                    if ($this->isFullySanitized($valExpr) || preg_match('/^[\'"][^"\']*[\'"]$/', $valExpr) === 1) {
                        continue;
                    }
                    $line = substr_count(substr($script, 0, (int) $match[0][1]), "\n") + 1 + $scriptOffset;
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf('Vue render function h()/createVNode() sets raw DOM property "%s" to "%s" without sanitization (XSS risk).', $propName, $valExpr),
                        remediation: 'Pass text children to h("div", text) (auto-escaped by Vue) or wrap HTML in DOMPurify.sanitize(...).',
                        line: $line,
                        snippet: $target->lineAt($line) ?? $match[0][0],
                        severity: Severity::High,
                    );
                }
            }
        }

        return $findings;
    }

    private function isSafeStaticObjectLiteral(string $expr): bool
    {
        if (!str_starts_with($expr, '{') || !str_ends_with($expr, '}')) {
            return false;
        }
        // If it mentions dangerous keys inside the literal, it is NOT safe
        if (preg_match('/\b(?:innerHTML|outerHTML|srcdoc|on[a-z]+|href|src)\s*:/i', $expr) === 1) {
            return false;
        }

        return true;
    }

    private function isDynamicOrUntrustedSpread(string $expr, string $script): bool
    {
        // Direct URL/query/Object.fromEntries/JSON.parse in template expression
        if (preg_match('/route\.query|URLSearchParams|location\.search|Object\.fromEntries|JSON\.parse|\$route/i', $expr) === 1) {
            return true;
        }

        // If it's a variable/computed ref, check if script derives it from URL/props/JSON/query OR avoid flagging Vue's `$attrs` unless tainted
        if ($expr === '$attrs') {
            return false;
        }

        if ($script !== '' && preg_match('/^[a-zA-Z_$][\w$]*$/', $expr) === 1) {
            // Check definition of this variable in script
            if (preg_match('/\b' . preg_quote($expr, '/') . '\b[^\n;]*(?:URLSearchParams|route\.query|location\.search|Object\.fromEntries|JSON\.parse|props\.|defineProps|fetch\(|axios|event\.data)/is', $script) === 1) {
                return true;
            }
            // If explicitly defined as a safe static literal object with only safe keys, do not flag
            if (preg_match('/\b(?:const|let)\s+' . preg_quote($expr, '/') . '\s*=\s*\{\s*(?:id|class|role|type|disabled|aria-[a-z]+|data-[a-z-]+)\s*:/i', $script) === 1) {
                return false;
            }
        }

        // Any other non-literal spread expression (like `userProps`, `linkAttrs`, etc.)
        return !str_starts_with($expr, '{');
    }

    private function isFullySanitized(string $expr): bool
    {
        if (preg_match(self::SANITIZER_CALL_REGEX, $expr) !== 1) {
            return false;
        }

        $openPos = strpos($expr, '(');
        if ($openPos === false) {
            return false;
        }
        $depth = 0;
        $len = strlen($expr);
        for ($i = $openPos; $i < $len; $i++) {
            if ($expr[$i] === '(') {
                $depth++;
            } elseif ($expr[$i] === ')') {
                $depth--;
                if ($depth === 0 && $i < $len - 1) {
                    return false;
                }
            }
        }

        if ($depth !== 0) {
            return false;
        }

        if (preg_match('/ADD_ATTR.*(?:onclick|onerror|onload|srcdoc)|ADD_TAGS.*(?:iframe|script|object|embed)/i', $expr) === 1) {
            return false;
        }

        return true;
    }
}
