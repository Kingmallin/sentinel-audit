<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\SecretsConfig;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class ConfigDebugEnabledRule extends AbstractRule
{
    public function id(): string
    {
        return 'CONFIG_DEBUG_ENABLED';
    }

    public function title(): string
    {
        return 'Debug mode or verbose error display enabled';
    }

    public function description(): string
    {
        return 'Flags APP_DEBUG=true, config/app.php debug defaulting to true, PHP display_errors=On, or Laravel runtime app.debug=true.';
    }

    public function category(): Category
    {
        return Category::SecretsConfig;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::High;
    }

    public function cwe(): ?string
    {
        return 'CWE-489';
    }

    public function owasp(): ?string
    {
        return 'A05:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        if ($target->isLaravelRuntime() || $target->language === 'env' || $target->language === 'ini') {
            return true;
        }

        $path = str_replace('\\', '/', strtolower($target->relativePath));

        return ($target->language === 'php' && str_ends_with($path, 'config/app.php'))
            || str_ends_with($path, 'php.ini')
            || str_ends_with($path, '.user.ini');
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        if ($target->isLaravelRuntime()) {
            $app = $target->metadata['config']['app'] ?? [];
            if (is_array($app) && ($app['debug'] ?? false) === true) {
                $env = strtolower((string) ($app['env'] ?? 'production'));

                return [$this->finding(
                    target: $target,
                    description: sprintf('Laravel runtime has app.debug=true (APP_ENV="%s"), which can expose stack traces and environment secrets on errors.', $env),
                    remediation: 'Set APP_DEBUG=false in production environments.',
                    severity: $env === 'production' ? Severity::Critical : Severity::Medium,
                )];
            }

            return [];
        }

        if ($target->language === 'env') {
            $basename = strtolower(basename($target->relativePath));
            if (str_ends_with($basename, '.example') || str_ends_with($basename, '.sample')) {
                return [];
            }

            $entries = $context->envParser->parse($target->content);
            $appEnv = 'unknown';
            foreach ($entries as $entry) {
                if (strtoupper($entry->key) === 'APP_ENV') {
                    $appEnv = strtolower($entry->value);
                }
            }

            $findings = [];
            foreach ($entries as $entry) {
                if (strtoupper($entry->key) === 'APP_DEBUG' && in_array(strtolower($entry->value), ['true', '1', 'on'], true)) {
                    $isProd = $appEnv === 'production' || str_contains($basename, 'prod');
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf(
                            'APP_DEBUG is enabled%s. Stack traces in debug mode frequently leak environment variables, DB credentials, and internal paths.',
                            $isProd ? ' in a production environment file' : ''
                        ),
                        remediation: 'Set APP_DEBUG=false before deploying to staging or production.',
                        line: $entry->line,
                        snippet: $entry->rawLine,
                        severity: $isProd ? Severity::Critical : Severity::Medium,
                    );
                }
            }

            return $findings;
        }

        if ($target->language === 'php') {
            if (preg_match('/[\'"]debug[\'"]\s*=>\s*(?:\(bool\)\s*)?(?:env\([^,]+,\s*)?true\b/i', $target->content, $match, PREG_OFFSET_CAPTURE)) {
                $line = $target->lineFromOffset((int) $match[0][1]);

                return [$this->finding(
                    target: $target,
                    description: 'config/app.php defaults "debug" to true when APP_DEBUG is unset.',
                    remediation: 'Change the fallback default to false: "debug" => (bool) env("APP_DEBUG", false).',
                    line: $line,
                    snippet: $target->lineAt($line),
                    severity: Severity::High,
                )];
            }

            return [];
        }

        // php.ini / .user.ini
        if (preg_match('/^\s*display_errors\s*=\s*(?:On|1|true)\b/im', $target->content, $match, PREG_OFFSET_CAPTURE)) {
            $line = $target->lineFromOffset((int) $match[0][1]);

            return [$this->finding(
                target: $target,
                description: 'PHP configuration enables display_errors=On, leaking internal file paths and stack traces to clients.',
                remediation: 'Set display_errors = Off and log_errors = On in production PHP configurations.',
                line: $line,
                snippet: $target->lineAt($line),
                severity: Severity::High,
            )];
        }

        return [];
    }
}
