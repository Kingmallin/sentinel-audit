<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\VueFrontend;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Detects unsafe cross-window postMessage and Origin validation flaws:
 *  - window.addEventListener('message', ...) without checking event.origin (CWE-346)
 *  - postMessage(..., '*') sending sensitive session/token data to wildcard origin (CWE-201)
 *  - Bypassable origin checks using indexOf/includes/endsWith('domain') (CWE-346)
 */
final class JsPostMessageOriginRule extends AbstractRule
{
    public function id(): string
    {
        return 'JS_POSTMESSAGE_ORIGIN_FLAW';
    }

    public function title(): string
    {
        return 'Insecure postMessage handler, wildcard targetOrigin, or bypassable origin check';
    }

    public function description(): string
    {
        return 'Flags message event listeners that omit event.origin validation, postMessage() calls sending tokens to "*", and origin checks using bypassable indexOf/includes/endsWith substring matches.';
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
        return 'CWE-346';
    }

    public function owasp(): ?string
    {
        return 'A01:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        return in_array($target->language, ['vue', 'javascript', 'typescript'], true);
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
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

        // 1. addEventListener('message', ...) without event.origin validation
        if (preg_match_all('/addEventListener\s*\(\s*[\'"]message[\'"]\s*,\s*([^)]+\)\s*=>\s*\{|function\s*\([^)]*\)\s*\{)/i', $code, $matches, PREG_OFFSET_CAPTURE)) {
            foreach ($matches[0] as $m) {
                $offset = (int) $m[1];
                $window = substr($code, $offset, 500);
                if (preg_match('/\.origin\b/', $window) !== 1) {
                    $line = substr_count(substr($code, 0, $offset), "\n") + 1 + $lineOffset;
                    $findings[] = $this->finding(
                        target: $target,
                        description: 'window.addEventListener("message", ...) processes cross-window messages without validating event.origin (CWE-346). Any malicious webpage can send forged messages.',
                        remediation: 'Verify event.origin strictly equals an exact trusted origin (e.g. if (event.origin !== "https://app.example.com") return;) before trusting event.data.',
                        line: $line,
                        snippet: $target->lineAt($line) ?? $m[0],
                        severity: Severity::High,
                    );
                }
            }
        }

        // 2. postMessage(data, '*') — leaking sensitive data to any origin (CWE-201)
        if (preg_match_all('/\.postMessage\s*\(\s*(\{[^}]*\}|[^,]+),\s*[\'"]\*[\'"]\s*\)/is', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $payload = $m[1][0];
                $isSensitive = preg_match('/token|session|auth|secret|jwt|password|user|cookie/i', $payload) === 1;
                $line = substr_count(substr($code, 0, (int) $m[0][1]), "\n") + 1 + $lineOffset;
                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf(
                        'postMessage() sends %s with wildcard targetOrigin "*", exposing the message to any embedding origin (CWE-201).',
                        $isSensitive ? 'sensitive session/token data' : 'cross-window data'
                    ),
                    remediation: 'Specify the exact expected recipient origin (e.g. "https://parent.example.com") as the second argument to postMessage().',
                    line: $line,
                    snippet: $target->lineAt($line) ?? $m[0][0],
                    severity: $isSensitive ? Severity::High : Severity::Medium,
                );
            }
        }

        // 3. Bypassable origin validation: origin.indexOf('domain'), origin.includes('domain'), origin.endsWith('domain') without leading dot
        $weakOriginPattern = '/\borigin\.(indexOf|includes|endsWith)\s*\(\s*[\'"]([^\'"]+)[\'"]\s*\)/i';
        if (preg_match_all($weakOriginPattern, $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $method = strtolower($m[1][0]);
                $needle = $m[2][0];
                // endsWith('.example.com') with leading dot is narrower, though still needs protocol check; without dot or indexOf/includes is trivially bypassed
                if ($method === 'endswith' && str_starts_with($needle, 'https://')) {
                    continue;
                }
                $line = substr_count(substr($code, 0, (int) $m[0][1]), "\n") + 1 + $lineOffset;
                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf(
                        'Origin check uses bypassable .%s("%s"), which matches attacker domains such as "https://evil%s" or "https://%s.attacker.com" (CWE-346).',
                        $m[1][0],
                        $needle,
                        $needle,
                        $needle
                    ),
                    remediation: 'Compare event.origin against an exact allowlist of full origins (e.g. ALLOWED_ORIGINS.includes(event.origin) with exact "https://..." entries).',
                    line: $line,
                    snippet: $target->lineAt($line) ?? $m[0][0],
                    severity: $method === 'endswith' ? Severity::High : Severity::Medium,
                );
            }
        }

        return $findings;
    }
}
