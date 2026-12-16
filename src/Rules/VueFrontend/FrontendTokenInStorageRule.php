<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\VueFrontend;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class FrontendTokenInStorageRule extends AbstractRule
{
    public function id(): string
    {
        return 'FRONTEND_TOKEN_IN_STORAGE';
    }

    public function title(): string
    {
        return 'Auth token, payment data, or insecure auth cookie stored in browser JS';
    }

    public function description(): string
    {
        return 'Flags storing JWTs, tokens, passwords, or payment card numbers in localStorage/sessionStorage, or writing auth/session cookies via document.cookie (which cannot be HttpOnly).';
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
        return 'CWE-922';
    }

    public function owasp(): ?string
    {
        return 'A04:2021';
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
        $jsInfo = $context->jsAnalyzer->analyze($code, $lineOffset);

        $storageReceivers = ['localStorage', 'sessionStorage'];
        foreach ($jsInfo['aliases'] as $alias => $canonical) {
            if ($canonical === 'localStorage' || $canonical === 'sessionStorage') {
                $storageReceivers[] = preg_quote($alias, '/');
            }
        }
        $receiverGroup = '(?:' . implode('|', $storageReceivers) . ')';

        // 1. localStorage / sessionStorage (including aliased references) with tokens, sessions, passwords, or payment/PII keys
        $storagePattern = '/' . $receiverGroup . '(?:\.setItem\s*\(\s*[\'"]([^\'"]*(?:token|jwt|auth|bearer|secret|password|api_?key|session|card_?number|credit_?card|cvv|ssn|pan)[^\'"]*)[\'"]|\s*\[\s*[\'"]([^\'"]*(?:token|jwt|auth|bearer|secret|password|api_?key|session|card_?number|credit_?card|cvv|ssn|pan)[^\'"]*)[\'"]\s*\]\s*=)/i';
        if (preg_match_all($storagePattern, $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $match) {
                $keyName = ($match[1][0] ?? '') !== '' ? $match[1][0] : ($match[2][0] ?? '');
                $line = substr_count(substr($code, 0, (int) $match[0][1]), "\n") + 1 + $lineOffset;
                $isPayment = preg_match('/card_?number|credit_?card|cvv|ssn|pan/i', $keyName) === 1;

                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf(
                        'Sensitive %s key "%s" is persisted in browser Web Storage, making it readable by any script on the origin.',
                        $isPayment ? 'payment/PII' : 'auth',
                        $keyName
                    ),
                    remediation: $isPayment
                        ? 'Never persist raw payment card details or PII in browser storage; use PCI-compliant tokenized payment elements.'
                        : 'Store session identifiers or tokens in HttpOnly, Secure, SameSite cookies (e.g. Laravel Sanctum SPA cookie authentication) instead of localStorage/sessionStorage.',
                    line: $line,
                    snippet: $target->lineAt($line) ?? $match[0][0],
                    severity: $isPayment ? Severity::Critical : Severity::Medium,
                );
            }
        }

        // 2. document.cookie setting auth/token/session cookie in JS (cannot be HttpOnly; often missing Secure/SameSite)
        $cookiePattern = '/document\.cookie\s*=\s*[^\n;]*(?:token|auth|session|jwt|sid)[^\n;]*/i';
        if (preg_match_all($cookiePattern, $code, $matches, PREG_OFFSET_CAPTURE)) {
            foreach ($matches[0] as $match) {
                $line = substr_count(substr($code, 0, (int) $match[1]), "\n") + 1 + $lineOffset;
                $snippet = $match[0];
                $missing = ['HttpOnly (impossible via JS)'];
                if (stripos($snippet, 'secure') === false) {
                    $missing[] = 'Secure';
                }
                if (stripos($snippet, 'samesite') === false) {
                    $missing[] = 'SameSite';
                }

                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('Authentication cookie is written from client-side JavaScript via document.cookie (missing: %s) (CWE-1004).', implode(', ', $missing)),
                    remediation: 'Issue session/auth cookies exclusively from the server Set-Cookie header with HttpOnly, Secure, and SameSite=Lax/Strict.',
                    line: $line,
                    snippet: $target->lineAt($line) ?? $snippet,
                    severity: Severity::Medium,
                );
            }
        }

        return $findings;
    }
}
