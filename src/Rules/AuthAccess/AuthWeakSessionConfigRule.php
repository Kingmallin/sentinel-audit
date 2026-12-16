<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\AuthAccess;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class AuthWeakSessionConfigRule extends AbstractRule
{
    public function id(): string
    {
        return 'AUTH_WEAK_SESSION_CONFIG';
    }

    public function title(): string
    {
        return 'Insecure session or cookie configuration';
    }

    public function description(): string
    {
        return 'Flags weak session cookie settings (http_only=false, secure=false, encrypt=false, same_site=none) in config/session.php, .env, or Laravel runtime config.';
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
        return 'CWE-614';
    }

    public function owasp(): ?string
    {
        return 'A05:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        if ($target->isLaravelRuntime()) {
            return true;
        }

        if ($target->language === 'env') {
            return true;
        }

        $path = str_replace('\\', '/', strtolower($target->relativePath));

        return $target->language === 'php'
            && (str_ends_with($path, 'config/session.php') || stripos($target->content, 'set-cookie:') !== false);
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        if ($target->isLaravelRuntime()) {
            return $this->analyzeRuntime($target);
        }

        if ($target->language === 'env') {
            $basename = strtolower(basename($target->relativePath));
            if (str_ends_with($basename, '.example') || str_ends_with($basename, '.sample') || str_ends_with($basename, '.dist')) {
                return [];
            }

            return $this->analyzeEnv($target, $context);
        }

        $path = str_replace('\\', '/', strtolower($target->relativePath));
        if (str_ends_with($path, 'config/session.php')) {
            return $this->analyzeSessionConfigFile($target);
        }

        return $this->analyzeRawSetCookieHeaders($target, $context);
    }

    /**
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeRuntime(ScanTarget $target): array
    {
        $session = $target->metadata['config']['session'] ?? null;
        if (!is_array($session)) {
            return [];
        }

        $findings = [];
        if (($session['http_only'] ?? true) === false) {
            $findings[] = $this->finding(
                target: $target,
                description: 'Laravel runtime config session.http_only is false, allowing JavaScript (XSS) to steal session cookies.',
                remediation: 'Set "http_only" => true in config/session.php.',
                severity: Severity::High,
            );
        }
        if (($session['secure'] ?? null) === false) {
            $findings[] = $this->finding(
                target: $target,
                description: 'Laravel runtime config session.secure is explicitly false, allowing session cookies over unencrypted HTTP.',
                remediation: 'Set SESSION_SECURE_COOKIE=true in production and "secure" => env("SESSION_SECURE_COOKIE", true).',
                severity: Severity::High,
            );
        }
        if (strtolower((string) ($session['same_site'] ?? 'lax')) === 'none' && ($session['secure'] ?? false) !== true) {
            $findings[] = $this->finding(
                target: $target,
                description: 'Laravel runtime config sets session.same_site to "none" without secure=true, exposing sessions to CSRF and interception.',
                remediation: 'Use same_site => "lax" or "strict", or enable secure=true if cross-site cookies are strictly required.',
                severity: Severity::Medium,
            );
        }

        return $findings;
    }

    /**
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeEnv(ScanTarget $target, ScanContext $context): array
    {
        $findings = [];
        foreach ($context->envParser->parse($target->content) as $entry) {
            $key = strtoupper($entry->key);
            $val = strtolower(trim($entry->value));

            if ($key === 'SESSION_SECURE_COOKIE' && in_array($val, ['false', '0', 'off'], true)) {
                $findings[] = $this->finding(
                    target: $target,
                    description: 'SESSION_SECURE_COOKIE is disabled in environment config, allowing session cookies over plaintext HTTP.',
                    remediation: 'Set SESSION_SECURE_COOKIE=true for all HTTPS deployments.',
                    line: $entry->line,
                    snippet: $entry->rawLine,
                    severity: Severity::High,
                );
            }

            if ($key === 'SESSION_HTTP_ONLY' && in_array($val, ['false', '0', 'off'], true)) {
                $findings[] = $this->finding(
                    target: $target,
                    description: 'SESSION_HTTP_ONLY is disabled, allowing client-side scripts to read session cookies.',
                    remediation: 'Set SESSION_HTTP_ONLY=true.',
                    line: $entry->line,
                    snippet: $entry->rawLine,
                    severity: Severity::High,
                );
            }

            if ($key === 'SESSION_ENCRYPT' && in_array($val, ['false', '0', 'off'], true)) {
                $findings[] = $this->finding(
                    target: $target,
                    description: 'SESSION_ENCRYPT is disabled, storing session payloads unencrypted on the session backend.',
                    remediation: 'Set SESSION_ENCRYPT=true to protect sensitive session data at rest.',
                    line: $entry->line,
                    snippet: $entry->rawLine,
                    severity: Severity::Low,
                );
            }
        }

        return $findings;
    }

    /**
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeSessionConfigFile(ScanTarget $target): array
    {
        $findings = [];
        $checks = [
            'http_only' => [
                'pattern' => '/[\'"]http_only[\'"]\s*=>\s*(?:env\([^,]+,\s*)?false\b/i',
                'desc' => 'config/session.php sets "http_only" to false, exposing session cookies to XSS theft.',
                'fix' => 'Set "http_only" => true in config/session.php.',
                'severity' => Severity::High,
            ],
            'secure' => [
                'pattern' => '/[\'"]secure[\'"]\s*=>\s*(?:env\([^,]+,\s*)?false\b/i',
                'desc' => 'config/session.php defaults "secure" cookie flag to false, permitting cookies over HTTP.',
                'fix' => 'Set "secure" => env("SESSION_SECURE_COOKIE", true) in production.',
                'severity' => Severity::Medium,
            ],
            'same_site' => [
                'pattern' => '/[\'"]same_site[\'"]\s*=>\s*[\'"]none[\'"]/i',
                'desc' => 'config/session.php sets "same_site" to "none", weakening CSRF protection.',
                'fix' => 'Use "same_site" => "lax" or "strict" unless cross-site embedding is required.',
                'severity' => Severity::Medium,
            ],
        ];

        foreach ($checks as $check) {
            if (preg_match($check['pattern'], $target->content, $match, PREG_OFFSET_CAPTURE)) {
                $line = $target->lineFromOffset((int) $match[0][1]);
                $findings[] = $this->finding(
                    target: $target,
                    description: $check['desc'],
                    remediation: $check['fix'],
                    line: $line,
                    snippet: $target->lineAt($line),
                    severity: $check['severity'],
                );
            }
        }

        return $findings;
    }

    /**
     * Audits raw PHP header('Set-Cookie: ...') calls for missing HttpOnly, Secure, or SameSite attributes.
     *
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeRawSetCookieHeaders(ScanTarget $target, ScanContext $context): array
    {
        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $finder = new \PhpParser\NodeFinder();
        $findings = [];

        foreach ($finder->findInstanceOf($ast, \PhpParser\Node\Expr\FuncCall::class) as $call) {
            if (!$call->name instanceof \PhpParser\Node\Name || strtolower($call->name->toString()) !== 'header') {
                continue;
            }
            $line = $call->getStartLine();
            $lineText = (string) $target->lineAt($line);
            if (stripos($lineText, 'set-cookie:') === false) {
                continue;
            }

            $missing = [];
            if (stripos($lineText, 'httponly') === false) {
                $missing[] = 'HttpOnly';
            }
            if (stripos($lineText, 'secure') === false) {
                $missing[] = 'Secure';
            }
            if (stripos($lineText, 'samesite=') === false) {
                $missing[] = 'SameSite';
            }

            if ($missing !== []) {
                $isSessionLike = preg_match('/sess|auth|token|jwt|sid|laravel/i', $lineText) === 1;
                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('Raw PHP header("Set-Cookie: ...") omits cookie security flag(s): %s.', implode(', ', $missing)),
                    remediation: 'Add HttpOnly, Secure, and SameSite=Lax (or Strict) attributes to Set-Cookie headers.',
                    line: $line,
                    snippet: $lineText,
                    severity: $isSessionLike ? Severity::High : Severity::Low,
                );
            }
        }

        return $findings;
    }
}
