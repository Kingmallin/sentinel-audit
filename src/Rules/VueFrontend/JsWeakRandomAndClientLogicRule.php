<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\VueFrontend;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Detects frontend security flaws in Vue/JS/TS:
 *  - Predictable Math.random() used for security tokens, reset codes, or keys (CWE-338)
 *  - Logging tokens/passwords/secrets via console.log() (CWE-532)
 *  - Unverified client-side JWT decoding via atob(token.split('.')[1]) for auth/admin UI (CWE-602)
 *  - Vue client-side template injection: <component :is="{ template: ... }" /> (CWE-1336)
 */
final class JsWeakRandomAndClientLogicRule extends AbstractRule
{
    public function id(): string
    {
        return 'JS_WEAK_RANDOM_AND_CLIENT_LOGIC';
    }

    public function title(): string
    {
        return 'Weak Math.random() security code, token logging, unverified JWT parse, or Vue template injection';
    }

    public function description(): string
    {
        return 'Flags Math.random() used for reset codes/tokens, console.log() printing access tokens/secrets, client-side unverified atob() JWT role parsing, and dynamic Vue <component :is="{ template: ... }"> compilation.';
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
        return 'CWE-338';
    }

    public function owasp(): ?string
    {
        return 'A02:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        return in_array($target->language, ['vue', 'javascript', 'typescript'], true);
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $findings = [];
        $script = $target->content;
        $scriptOffset = 0;

        if ($target->language === 'vue') {
            $doc = $context->vueParser->parse($target->content);
            if ($doc->template !== null) {
                $tplOffset = $doc->templateStartLine - 1;
                // Vue Client-Side Template Injection: <component :is="{ template: ... }" />
                if (preg_match_all('/<component\b[^>]*(?:v-bind:|:)is\s*=\s*"\{\s*template\s*:\s*([^}]+)\}"/i', $doc->template, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                    foreach ($matches as $m) {
                        $line = substr_count(substr($doc->template, 0, (int) $m[0][1]), "\n") + 1 + $tplOffset;
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('Vue <component :is="{ template: %s }"> compiles dynamic user/runtime strings as Vue templates (Client-Side Template Injection / XSS, CWE-1336).', trim($m[1][0])),
                            remediation: 'Never pass user-influenced strings into runtime Vue template compilation. Render data with static templates and {{ ... }} bindings.',
                            line: $line,
                            snippet: $target->lineAt($line) ?? $m[0][0],
                            severity: Severity::High,
                        );
                    }
                }
            }
            $script = $doc->script ?? '';
            $scriptOffset = $doc->scriptStartLine - 1;
        }

        if ($script === '') {
            return $findings;
        }

        // 1. Math.random() used in token / reset code / OTP / password / key / secret context (CWE-338)
        if (preg_match_all('/\bMath\.random\s*\(\s*\)/', $script, $matches, PREG_OFFSET_CAPTURE)) {
            foreach ($matches[0] as $m) {
                $offset = (int) $m[1];
                $contextSlice = substr($script, max(0, $offset - 160), 260);
                if (preg_match('/reset|token|code|secret|password|auth|nonce|csrf|otp|session|key/i', $contextSlice) === 1) {
                    $line = substr_count(substr($script, 0, $offset), "\n") + 1 + $scriptOffset;
                    $findings[] = $this->finding(
                        target: $target,
                        description: 'Math.random() is not cryptographically secure and produces predictable reset codes/tokens (CWE-338).',
                        remediation: 'Generate security tokens server-side with CSPRNG (random_bytes) or use Web Crypto crypto.getRandomValues() / crypto.randomUUID().',
                        line: $line,
                        snippet: $target->lineAt($line) ?? $m[0],
                        severity: Severity::High,
                    );
                }
            }
        }

        // 2. console.log/info/debug/warn printing accessToken / token / password / secret (CWE-532)
        if (preg_match_all('/console\.(?:log|info|debug|warn|error)\s*\([^)]*(?:accessToken|refreshToken|authToken|password|secret|jwt|apiKey|privateKey)[^)]*\)/i', $script, $matches, PREG_OFFSET_CAPTURE)) {
            foreach ($matches[0] as $m) {
                $line = substr_count(substr($script, 0, (int) $m[1]), "\n") + 1 + $scriptOffset;
                $findings[] = $this->finding(
                    target: $target,
                    description: 'Browser console statement logs sensitive authentication token or secret material (CWE-532).',
                    remediation: 'Remove console logging of tokens, credentials, and session secrets before shipping to production.',
                    line: $line,
                    snippet: $target->lineAt($line) ?? $m[0],
                    severity: Severity::Low,
                );
            }
        }

        // 3. Unverified client-side JWT payload decoding via atob(token.split('.')[1]) (CWE-602)
        if (preg_match_all('/JSON\.parse\s*\(\s*atob\s*\([^)]*\.split\s*\(\s*[\'"]\.[\'"]\s*\)\s*\[\s*1\s*\][^)]*\)\s*\)/i', $script, $matches, PREG_OFFSET_CAPTURE)) {
            foreach ($matches[0] as $m) {
                $line = substr_count(substr($script, 0, (int) $m[1]), "\n") + 1 + $scriptOffset;
                $findings[] = $this->finding(
                    target: $target,
                    description: 'Client decodes an unverified JWT payload via atob() to make UI/privilege decisions (CWE-602). Attackers can forge arbitrary JWT payloads in browser storage.',
                    remediation: 'Fetch verified user roles from an authenticated backend endpoint and enforce all authorization on the server.',
                    line: $line,
                    snippet: $target->lineAt($line) ?? $m[0],
                    severity: Severity::Medium,
                );
            }
        }

        return $findings;
    }
}
