<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\SecretsConfig;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class SecretLowEntropyRule extends AbstractRule
{
    private const SECRET_KEY_REGEX = '/(?:^|_)(?:APP_KEY|JWT_SECRET|AUTH_SECRET|SECRET|SECRET_KEY|API_SECRET|SIGNING_KEY|ENCRYPTION_KEY|CLIENT_SECRET|WEBHOOK_SECRET|SESSION_SECRET)$/i';

    public function id(): string
    {
        return 'SECRET_LOW_ENTROPY';
    }

    public function title(): string
    {
        return 'Low-entropy or predictable cryptographic secret';
    }

    public function description(): string
    {
        return 'Measures Shannon entropy of configured secrets and keys (including decoded base64: APP_KEY values) to detect repeated, sequential, or predictable strings.';
    }

    public function category(): Category
    {
        return Category::SecretsConfig;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::Medium;
    }

    public function cwe(): ?string
    {
        return 'CWE-330';
    }

    public function owasp(): ?string
    {
        return 'A02:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        return $target->language === 'env' || $target->isLaravelRuntime();
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $minEntropy = (float) $this->option($context, 'min_entropy', 3.5);
        $findings = [];

        if ($target->isLaravelRuntime()) {
            foreach ((array) ($target->metadata['secrets'] ?? []) as $key => $val) {
                if (!is_string($val) || $val === '' || preg_match(self::SECRET_KEY_REGEX, (string) $key) !== 1) {
                    continue;
                }
                $finding = $this->checkValue($target, (string) $key, $val, $minEntropy, null);
                if ($finding !== null) {
                    $findings[] = $finding;
                }
            }

            return $findings;
        }

        $basename = strtolower(basename($target->relativePath));
        if (str_ends_with($basename, '.example') || str_ends_with($basename, '.sample')) {
            return [];
        }

        foreach ($context->envParser->parse($target->content) as $entry) {
            if ($entry->value === '' || preg_match(self::SECRET_KEY_REGEX, $entry->key) !== 1) {
                continue;
            }
            if (preg_match('/^\$\{[A-Za-z0-9_]+\}$/', trim($entry->value)) === 1) {
                continue;
            }

            $finding = $this->checkValue($target, $entry->key, $entry->value, $minEntropy, $entry->line);
            if ($finding !== null) {
                $findings[] = $finding;
            }
        }

        return $findings;
    }

    private function checkValue(
        ScanTarget $target,
        string $key,
        string $value,
        float $minEntropy,
        ?int $line,
    ): ?\SentinelAudit\Core\Finding {
        $raw = $value;
        if (str_starts_with($value, 'base64:')) {
            $decoded = base64_decode(substr($value, 7), true);
            if ($decoded !== false && $decoded !== '') {
                $raw = $decoded;
            }
        }

        // Only evaluate entropy on strings long enough to avoid duplicating pure short-length errors on tiny strings
        if (strlen($raw) < 12) {
            return null;
        }

        $entropy = self::shannonEntropy($raw);
        if ($entropy >= $minEntropy) {
            return null;
        }

        return $this->finding(
            target: $target,
            description: sprintf(
                'Secret "%s" has low Shannon entropy (%.2f bits/byte; minimum threshold %.2f), indicating a repetitive or predictable value.',
                $key,
                $entropy,
                $minEntropy
            ),
            remediation: sprintf('Regenerate "%s" using a CSPRNG (e.g. php artisan key:generate or random_bytes(32)).', $key),
            line: $line,
            snippet: sprintf('%s=(entropy: %.2f)', $key, $entropy),
            metadata: [
                'key' => $key,
                'entropy' => round($entropy, 3),
                'min_entropy' => $minEntropy,
            ],
        );
    }

    public static function shannonEntropy(string $data): float
    {
        $len = strlen($data);
        if ($len === 0) {
            return 0.0;
        }

        $counts = count_chars($data, 1);
        $entropy = 0.0;
        foreach ($counts as $count) {
            $p = $count / $len;
            $entropy -= $p * log($p, 2);
        }

        return $entropy;
    }
}
