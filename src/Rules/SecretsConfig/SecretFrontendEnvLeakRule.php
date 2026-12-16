<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\SecretsConfig;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Flags private server secrets prefixed with VITE_, VUE_APP_, MIX_, NEXT_PUBLIC_, or NUXT_PUBLIC_
 * which bundlers inline directly into public browser JavaScript bundles.
 */
final class SecretFrontendEnvLeakRule extends AbstractRule
{
    private const PUBLIC_PREFIXES = ['VITE_', 'VUE_APP_', 'MIX_', 'NUXT_PUBLIC_', 'NEXT_PUBLIC_'];
    private const SENSITIVE_SUFFIX_REGEX = '/(?:SECRET|PRIVATE|PASSWORD|PASSWD|DB_PASS|API_SECRET|SERVICE_ROLE|SIGNING_KEY|ENCRYPTION_KEY|ACCESS_KEY|TOKEN_SECRET|STRIPE_SECRET|AWS_SECRET)/i';

    public function id(): string
    {
        return 'SECRET_FRONTEND_ENV_LEAK';
    }

    public function title(): string
    {
        return 'Server secret exposed to client bundle via public env prefix';
    }

    public function description(): string
    {
        return 'Detects VITE_*, VUE_APP_*, MIX_*, or *_PUBLIC_* environment variables that contain private secrets, passwords, or service keys which get compiled into public browser JS.';
    }

    public function category(): Category
    {
        return Category::SecretsConfig;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::Critical;
    }

    public function cwe(): ?string
    {
        return 'CWE-200';
    }

    public function owasp(): ?string
    {
        return 'A02:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        return in_array($target->language, ['env', 'vue', 'javascript', 'typescript'], true);
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $findings = [];

        if ($target->language === 'env') {
            foreach ($context->envParser->parse($target->content) as $entry) {
                if (!$this->hasPublicPrefix($entry->key)) {
                    continue;
                }
                if (preg_match(self::SENSITIVE_SUFFIX_REGEX, $entry->key) !== 1) {
                    continue;
                }

                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf(
                        'Environment variable "%s" uses a frontend bundler prefix that embeds its value directly into public client-side JavaScript.',
                        $entry->key
                    ),
                    remediation: sprintf('Remove the public prefix from "%s" and proxy calls requiring this secret through a server-side backend endpoint.', $entry->key),
                    line: $entry->line,
                    snippet: $entry->key . '=***',
                );
            }

            return $findings;
        }

        // Also catch import.meta.env.VITE_*SECRET* / process.env.VUE_APP_*SECRET* in Vue/JS/TS
        $pattern = '/(?:import\.meta\.env|process\.env)\.((?:VITE_|VUE_APP_|MIX_|NUXT_PUBLIC_|NEXT_PUBLIC_)[A-Z0-9_]+)/';
        if (preg_match_all($pattern, $target->content, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $match) {
                $varName = $match[1][0];
                if (preg_match(self::SENSITIVE_SUFFIX_REGEX, $varName) !== 1) {
                    continue;
                }

                $line = $target->lineFromOffset((int) $match[0][1]);
                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('Frontend code reads sensitive environment variable "%s", exposing it to every browser visitor.', $varName),
                    remediation: 'Never reference private secrets in Vue/client code. Move the integration to a backend API route.',
                    line: $line,
                    snippet: $target->lineAt($line) ?? $match[0][0],
                );
            }
        }

        return $findings;
    }

    private function hasPublicPrefix(string $key): bool
    {
        $upper = strtoupper($key);
        foreach (self::PUBLIC_PREFIXES as $prefix) {
            if (str_starts_with($upper, $prefix)) {
                return true;
            }
        }

        return false;
    }
}
