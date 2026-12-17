<?php

declare(strict_types=1);

namespace SentinelAudit\Laravel;

use Illuminate\Console\Command;
use SentinelAudit\Rules\DefaultRuleSet;

final class LaravelRulesCommand extends Command
{
    protected $signature = 'sentinel:rules
        {--config= : Path to sentinel.json or sentinel.php}
        {--pack= : Filter rules by pack (forms-db, auth-access, secrets-config, php-laravel, vue-frontend, live-http, custom)}
        {--json : Output rule list as JSON}';

    protected $description = 'List all available Sentinel Audit security rules and their enabled status';

    public function handle(): int
    {
        $configOption = $this->option('config');
        $explicitConfigPath = is_string($configOption) && $configOption !== '' ? $configOption : null;
        $config = SentinelServiceProvider::resolveConfig($this->laravel, $explicitConfigPath);

        $registry = DefaultRuleSet::createRegistry($config);
        $packOption = $this->option('pack');
        $packFilter = is_string($packOption) && trim($packOption) !== '' ? strtolower(trim($packOption)) : null;

        $rows = [];
        $jsonItems = [];

        foreach ($registry->all() as $rule) {
            if ($packFilter !== null && $rule->category()->value !== $packFilter) {
                continue;
            }

            $enabled = $config->isRuleEnabled($rule);
            $rows[] = [
                $rule->id(),
                $rule->category()->value,
                strtoupper($rule->defaultSeverity()->value),
                $enabled ? 'ENABLED' : 'IGNORED',
                $rule->cwe() ?? '-',
                $rule->title(),
            ];

            $jsonItems[] = [
                'id' => $rule->id(),
                'pack' => $rule->category()->value,
                'severity' => $rule->defaultSeverity()->value,
                'enabled' => $enabled,
                'cwe' => $rule->cwe(),
                'owasp' => $rule->owasp(),
                'title' => $rule->title(),
                'description' => $rule->description(),
            ];
        }

        if ((bool) $this->option('json')) {
            $this->line(json_encode(
                $jsonItems,
                JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR
            ));

            return self::SUCCESS;
        }

        $this->table(['Rule ID', 'Pack', 'Severity', 'Status', 'CWE', 'Title'], $rows);
        $this->info(sprintf('Total rules: %d', count($rows)));

        return self::SUCCESS;
    }
}
