<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\VueFrontend;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Detects classic JavaScript Prototype Pollution (CWE-1321) in recursive merge/extend/assign
 * helpers that iterate keys from untrusted objects without guarding __proto__, constructor, or prototype.
 */
final class JsPrototypePollutionRule extends AbstractRule
{
    public function id(): string
    {
        return 'JS_PROTOTYPE_POLLUTION';
    }

    public function title(): string
    {
        return 'Potential JavaScript Prototype Pollution in object merge loop';
    }

    public function description(): string
    {
        return 'Flags dynamic property assignment loops (for (const key in source) { target[key] = ... }) that lack guards against __proto__, constructor, and prototype keys.';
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
        return 'CWE-1321';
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

        $code = $target->content;
        $lineOffset = 0;

        if ($target->language === 'vue') {
            $doc = $context->vueParser->parse($target->content);
            if ($doc->script === null) {
                return [];
            }
            $code = $doc->script;
            $lineOffset = $doc->scriptStartLine - 1;
        }

        $findings = [];

        if (preg_match_all('/(?:for\s*\(\s*(?:const|let|var)\s+(?:\[?\s*([a-zA-Z_$][\w$]*)[^\)]*\)\s*[^{]*\{|Object\.(?:keys|entries)\s*\([^)]+\)\.forEach\s*\(\s*\(?\s*\[?\s*([a-zA-Z_$][\w$]*)[^{]*\{))/i', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $keyVar = ($m[1][0] ?? '') !== '' ? $m[1][0] : ($m[2][0] ?? '');
                if ($keyVar === '') {
                    continue;
                }
                $offset = (int) $m[0][1];
                $loopWindow = substr($code, $offset, 450);

                // Must write dynamically to target[key] = ...
                if (preg_match('/[a-zA-Z_$][\w$]*\s*\[\s*' . preg_quote($keyVar, '/') . '\s*\]\s*=/', $loopWindow) !== 1) {
                    continue;
                }

                // Check if __proto__ / constructor / prototype is blocked
                if (preg_match('/__proto__|constructor|prototype/', $loopWindow) === 1) {
                    continue;
                }

                // Skip benign React/Vue local state updater loops: setDays((prev) => { ... Object.entries(prev) ... })
                $preContext = substr($code, max(0, $offset - 180), min($offset, 180));
                if (
                    preg_match('/\bset[A-Z]\w*\s*\(\s*\(?\s*([a-zA-Z_$][\w$]*)\s*\)?\s*=>\s*\{/', $preContext, $stateMatch) === 1
                    && preg_match('/Object\.(?:keys|entries)\s*\(\s*' . preg_quote($stateMatch[1], '/') . '\s*\)/', $m[0][0]) === 1
                ) {
                    continue;
                }

                $line = substr_count(substr($code, 0, $offset), "\n") + 1 + $lineOffset;
                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('Object merge loop assigns dynamic property "[%s]" without rejecting "__proto__", "constructor", or "prototype" keys (Prototype Pollution, CWE-1321).', $keyVar),
                    remediation: 'Skip dangerous keys (`if (key === "__proto__" || key === "constructor" || key === "prototype") continue;`) and prefer Object.create(null) or Map for untrusted dictionaries.',
                    line: $line,
                    snippet: $target->lineAt($line) ?? $m[0][0],
                    severity: Severity::High,
                );
            }
        }

        // 2. Dotted-path property setter: const parts = path.split('.'); ... cur = cur[part] ... cur[last] = value
        if (preg_match_all('/\.split\s*\(\s*[\'"]\.[\'"]\s*\)/', $code, $spMatches, PREG_OFFSET_CAPTURE)) {
            foreach ($spMatches[0] as $sm) {
                $offset = (int) $sm[1];
                $window = substr($code, $offset, 500);
                // Must traverse/assign via dynamic bracket indexing (cur[key] = ... or cur[parts[i]] = ...) without blocking __proto__/constructor/prototype
                $hasDynamicBracketWrite = preg_match('/[a-zA-Z_$][\w$]*\s*\[\s*[a-zA-Z_$][\w$\[\].+-]*\s*\]\s*=/', $window) === 1;
                $hasProtoGuard = preg_match('/__proto__|constructor|prototype/', $window) === 1;
                // Exclude JWT token.split('.')[1] reads (which don't assign via bracket notation)
                if ($hasDynamicBracketWrite && !$hasProtoGuard) {
                    $line = substr_count(substr($code, 0, $offset), "\n") + 1 + $lineOffset;
                    $findings[] = $this->finding(
                        target: $target,
                        description: 'Dotted-path property traversal splits on "." and writes via dynamic bracket notation without blocking "__proto__", "constructor", or "prototype" segments (Prototype Pollution, CWE-1321).',
                        remediation: 'Reject any path segment equal to "__proto__", "constructor", or "prototype" before traversing or assigning nested object properties.',
                        line: $line,
                        snippet: $target->lineAt($line) ?? $sm[0],
                        severity: Severity::High,
                    );
                }
            }
        }

        return $findings;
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
