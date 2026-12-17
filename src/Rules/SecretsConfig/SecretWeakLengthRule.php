<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\SecretsConfig;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class SecretWeakLengthRule extends AbstractRule
{
    private const SECRET_KEY_REGEX = '/(?:^|_)(?:APP_KEY|JWT_SECRET|AUTH_SECRET|SECRET|SECRET_KEY|API_SECRET|SIGNING_KEY|ENCRYPTION_KEY|PRIVATE_KEY|CLIENT_SECRET|WEBHOOK_SECRET|SESSION_SECRET|TOKEN_SECRET|HMAC_KEY)$/i';
    private const PASSWORD_KEY_REGEX = '/(?:^|_)(?:PASSWORD|PASSWD|DB_PASS|REDIS_PASS|MAIL_PASS|SMTP_PASS)$/i';

    private const EXTERNAL_SAAS_EMPTY_DEFAULT_KEYS = [
        'ALGOLIA_SECRET',
        'STRIPE_SECRET',
        'STRIPE_KEY',
        'OPENAI_API_KEY',
        'ANTHROPIC_API_KEY',
        'AWS_SECRET_ACCESS_KEY',
        'MAILGUN_SECRET',
        'POSTMARK_TOKEN',
        'TWILIO_AUTH_TOKEN',
        'SENDGRID_API_KEY',
        'PUSHER_APP_SECRET',
        'RESEND_KEY',
        'PAYPAL_CLIENT_SECRET',
        'GITHUB_CLIENT_SECRET',
        'GOOGLE_CLIENT_SECRET',
        'SENTRY_DSN',
        'SLACK_BOT_USER_OAUTH_TOKEN',
    ];

    private const EXTERNAL_SAAS_PROVIDER_PREFIX_REGEX = '/^(?:ALGOLIA|STRIPE|OPENAI|ANTHROPIC|AWS|MAILGUN|POSTMARK|TWILIO|SENDGRID|PUSHER|RESEND|PAYPAL|GITHUB|GOOGLE|FACEBOOK|TWITTER|GITLAB|BITBUCKET|DISCORD|SENTRY|SLACK|SCOUT_ALGOLIA)_/i';
    private const SIGNING_OR_AUTH_SECRET_REGEX = '/(?:APP_KEY|JWT_SECRET|WEBHOOK_SECRET|SIGNING_SECRET|SIGNING_KEY|HMAC_SECRET|HMAC_KEY|SESSION_SECRET|COOKIE_SECRET|PARTNER_SECRET|TOKEN_SECRET|AUTH_SECRET|ENCRYPTION_KEY)/i';

    private const WEAK_DEFAULTS = [
        'secret', 'password', 'passwd', 'changeme', 'change_me', 'default', 'admin', 'root',
        '123456', '12345678', '123456789', 'qwerty', 'test', 'testing', 'laravel', 'supersecret',
        'mysecret', 'your-secret', 'your_secret', 'replace_me', 'placeholder', 'example',
    ];

    public function id(): string
    {
        return 'SECRET_WEAK_LENGTH';
    }

    public function title(): string
    {
        return 'Weak, short, or default secret/password configured';
    }

    public function description(): string
    {
        return 'Validates minimum length and rejects weak/default values for APP_KEY, JWT secrets, signing keys, API secrets, and passwords in .env, config/*.php, and Laravel runtime.';
    }

    public function category(): Category
    {
        return Category::secretsConfig();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::high();
    }

    public function cwe(): ?string
    {
        return 'CWE-326';
    }

    public function owasp(): ?string
    {
        return 'A02:2021';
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

        return $target->language === 'php' && preg_match('#(^|/)config/#', $path) === 1;
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $minSecretLen = (int) $this->option($context, 'min_secret_length', 32);
        $minPasswordLen = (int) $this->option($context, 'min_password_length', 12);
        $includeExample = (bool) $this->option($context, 'include_example_files', false);

        if ($target->isLaravelRuntime()) {
            return $this->analyzeRuntime($target, $minSecretLen, $minPasswordLen);
        }

        if ($target->language === 'env') {
            $basename = strtolower(basename($target->relativePath));
            if (!$includeExample && (str_ends_with($basename, '.example') || str_ends_with($basename, '.sample') || str_ends_with($basename, '.dist'))) {
                return [];
            }

            return $this->analyzeEnv($target, $context, $minSecretLen, $minPasswordLen);
        }

        return $this->analyzePhpConfig($target, $context, $minSecretLen, $minPasswordLen);
    }

    /**
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeRuntime(ScanTarget $target, int $minSecretLen, int $minPasswordLen): array
    {
        $secrets = $target->metadata['secrets'] ?? [];
        if (!is_array($secrets)) {
            return [];
        }

        $findings = [];
        foreach ($secrets as $name => $value) {
            if (!is_string($value)) {
                continue;
            }
            $isPassword = preg_match(self::PASSWORD_KEY_REGEX, (string) $name) === 1;
            $required = $isPassword ? $minPasswordLen : $minSecretLen;
            $finding = $this->evaluateSecret($target, (string) $name, $value, $required, null, $name . '=***');
            if ($finding !== null) {
                $findings[] = $finding;
            }
        }

        return $findings;
    }

    /**
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeEnv(ScanTarget $target, ScanContext $context, int $minSecretLen, int $minPasswordLen): array
    {
        $findings = [];

        foreach ($context->envParser->parse($target->content) as $entry) {
            $isSecret = preg_match(self::SECRET_KEY_REGEX, $entry->key) === 1;
            $isPassword = !$isSecret && preg_match(self::PASSWORD_KEY_REGEX, $entry->key) === 1;

            if (!$isSecret && !$isPassword) {
                continue;
            }

            // Skip empty optional passwords (e.g. REDIS_PASSWORD=null or blank MAIL_PASSWORD), but NEVER skip empty APP_KEY or JWT_SECRET
            $valLower = strtolower(trim($entry->value));
            if ($entry->value === '' || $valLower === 'null') {
                if (in_array(strtoupper($entry->key), ['APP_KEY', 'JWT_SECRET', 'AUTH_SECRET', 'ENCRYPTION_KEY', 'SESSION_SECRET'], true)) {
                    $findings[] = $this->finding(
                        $target,
                        sprintf('Critical security key "%s" is empty or null.', $entry->key),
                        sprintf('Generate a cryptographically random secret of at least %d bytes (e.g. php artisan key:generate or openssl rand -base64 32).', $minSecretLen),
                        $entry->line,
                        $entry->key . '=(empty)',
                        Severity::critical(),
                    );
                }
                continue;
            }

            $required = $isPassword ? $minPasswordLen : $minSecretLen;
            $finding = $this->evaluateSecret($target, $entry->key, $entry->value, $required, $entry->line, $entry->key . '=' . $this->mask($entry->value));
            if ($finding !== null) {
                $findings[] = $finding;
            }
        }

        return $findings;
    }

    /**
     * Inspects config/*.php for insecure hardcoded fallbacks in env('SECRET_KEY', 'weak_default').
     *
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzePhpConfig(ScanTarget $target, ScanContext $context, int $minSecretLen, int $minPasswordLen): array
    {
        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $findings = [];
        $finder = new \PhpParser\NodeFinder();

        foreach ($finder->findInstanceOf($ast, \PhpParser\Node\Expr\FuncCall::class) as $call) {
            if (!$call->name instanceof \PhpParser\Node\Name || strtolower($call->name->toString()) !== 'env') {
                continue;
            }
            $args = $call->getArgs();
            if (count($args) < 2) {
                continue;
            }
            if (!$args[0]->value instanceof \PhpParser\Node\Scalar\String_ || !$args[1]->value instanceof \PhpParser\Node\Scalar\String_) {
                continue;
            }

            $key = $args[0]->value->value;
            $fallback = $args[1]->value->value;

            $isSecret = preg_match(self::SECRET_KEY_REGEX, $key) === 1;
            $isPassword = !$isSecret && preg_match(self::PASSWORD_KEY_REGEX, $key) === 1;
            if (!$isSecret && !$isPassword) {
                continue;
            }

            $line = $call->getStartLine();
            $required = $isPassword ? $minPasswordLen : $minSecretLen;

            if ($fallback === '') {
                if (!$isSecret || $this->isExternalSaasApiKey($key)) {
                    continue;
                }
                $findings[] = $this->finding(
                    $target,
                    sprintf(
                        'Configuration defaults security secret "%s" to an empty string "". If the environment variable is unset, HMAC signatures or encryption can be trivially forged with an empty key.',
                        $key
                    ),
                    sprintf('Remove the empty-string fallback for env("%s") and fail closed if the secret is missing or shorter than %d bytes.', $key, $required),
                    $line,
                    sprintf("env('%s', '')", $key),
                    Severity::critical(),
                );
                continue;
            }

            $effectiveLen = $this->effectiveByteLength($fallback);

            $findings[] = $this->finding(
                $target,
                sprintf(
                    'Configuration provides a hardcoded fallback value for "%s" (length %d, required >= %d). Hardcoded secret defaults weaken deployments when env vars are missing.',
                    $key,
                    $effectiveLen,
                    $required
                ),
                sprintf('Remove the hardcoded fallback for env("%s") and fail fast if the environment variable is unset.', $key),
                $line,
                sprintf("env('%s', '%s')", $key, $this->mask($fallback)),
                $effectiveLen < $required ? Severity::high() : Severity::medium(),
            );
        }

        return $findings;
    }

    private function evaluateSecret(
        ScanTarget $target,
        string $key,
        string $value,
        int $requiredLength,
        ?int $line,
        string $maskedSnippet
    ): ?\SentinelAudit\Core\Finding {
        // Ignore env variable interpolation references like ${OTHER_KEY}
        if (preg_match('/^\$\{[A-Za-z0-9_]+\}$/', trim($value)) === 1) {
            return null;
        }

        $lower = strtolower(trim($value));
        foreach (self::WEAK_DEFAULTS as $weak) {
            if ($lower === $weak || str_contains($lower, 'your-secret') || str_contains($lower, 'changeme')) {
                return $this->finding(
                    $target,
                    sprintf('Security secret "%s" uses a weak or default placeholder value.', $key),
                    sprintf('Replace "%s" with a unique cryptographically random value of at least %d bytes.', $key, $requiredLength),
                    $line,
                    $maskedSnippet,
                    Severity::critical(),
                    null,
                    ['key' => $key, 'reason' => 'weak_default'],
                );
            }
        }

        $effectiveLen = $this->effectiveByteLength($value);
        if ($effectiveLen < $requiredLength) {
            return $this->finding(
                $target,
                sprintf(
                    'Security secret "%s" is too short (%d bytes/chars; minimum required is %d). Short secrets are vulnerable to brute-force and offline cracking.',
                    $key,
                    $effectiveLen,
                    $requiredLength
                ),
                sprintf('Rotate "%s" to a cryptographically strong value of at least %d bytes (e.g. openssl rand -base64 32).', $key, $requiredLength),
                $line,
                $maskedSnippet,
                $effectiveLen < (int) ($requiredLength / 2) ? Severity::critical() : Severity::high(),
                null,
                [
                    'key' => $key,
                    'actual_length' => $effectiveLen,
                    'required_length' => $requiredLength,
                ],
            );
        }

        return null;
    }

    private function effectiveByteLength(string $value): int
    {
        if (str_starts_with($value, 'base64:')) {
            $decoded = base64_decode(substr($value, 7), true);
            if ($decoded !== false) {
                return strlen($decoded);
            }
        }

        return strlen($value);
    }

    private function isExternalSaasApiKey(string $key): bool
    {
        $upper = strtoupper(trim($key));
        if (in_array($upper, self::EXTERNAL_SAAS_EMPTY_DEFAULT_KEYS, true)) {
            return true;
        }
        if (preg_match(self::SIGNING_OR_AUTH_SECRET_REGEX, $upper) === 1) {
            return false;
        }

        return preg_match(self::EXTERNAL_SAAS_PROVIDER_PREFIX_REGEX, $upper) === 1;
    }

    private function mask(string $value): string
    {
        $len = strlen($value);
        if ($len <= 4) {
            return str_repeat('*', $len);
        }

        return substr($value, 0, 2) . str_repeat('*', min(12, $len - 4)) . substr($value, -2);
    }
}
