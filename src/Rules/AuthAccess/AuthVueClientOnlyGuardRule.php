<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\AuthAccess;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class AuthVueClientOnlyGuardRule extends AbstractRule
{
    public function id(): string
    {
        return 'AUTH_VUE_CLIENT_ONLY_GUARD';
    }

    public function title(): string
    {
        return 'Client-side trust of tamperable auth/role flags';
    }

    public function description(): string
    {
        return 'Detects Vue/JS authorization or router guard checks relying on client-modifiable localStorage/sessionStorage flags (e.g. isAdmin, role) or query-string bypasses.';
    }

    public function category(): Category
    {
        return Category::AuthAccess;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::Medium;
    }

    public function cwe(): ?string
    {
        return 'CWE-602';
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
        $script = $target->content;
        $lineOffset = 0;

        if ($target->language === 'vue') {
            $doc = $context->vueParser->parse($target->content);
            if ($doc->script === null) {
                return [];
            }
            $script = $doc->script;
            $lineOffset = $doc->scriptStartLine - 1;
        }

        $findings = [];
        $patterns = [
            '/(?:localStorage|sessionStorage)\.getItem\s*\(\s*[\'"](?:is_?admin|admin|role|user_?role|permissions?|authenticated|is_?auth)[\'"]\s*\)/i' =>
                'Authorization check reads a client-tamperable flag from Web Storage (localStorage/sessionStorage).',
            '/(?:route|to)\.query\.(?:admin|bypass|auth|role|debug)\b/i' =>
                'Client-side route/auth logic inspects URL query parameters for privilege or bypass state.',
        ];

        foreach ($patterns as $regex => $message) {
            if (preg_match_all($regex, $script, $matches, PREG_OFFSET_CAPTURE)) {
                foreach ($matches[0] as $match) {
                    $line = substr_count(substr($script, 0, (int) $match[1]), "\n") + 1 + $lineOffset;
                    $findings[] = $this->finding(
                        target: $target,
                        description: $message . ' Client-side guards are UI-only and can be bypassed trivially in DevTools.',
                        remediation: 'Fetch verified user claims from a server-authenticated endpoint (e.g. /api/me backed by HttpOnly session/token) and enforce all authorization on the backend.',
                        line: $line,
                        snippet: $target->lineAt($line) ?? $match[0],
                    );
                }
            }
        }

        return $findings;
    }
}
