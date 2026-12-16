<?php

declare(strict_types=1);

namespace SentinelAudit\Laravel;

use Illuminate\Console\Command;
use SentinelAudit\Config\Config;
use SentinelAudit\Rules\DefaultRuleSet;

final class LaravelRulesCommand extends Command
{
    protected $signature = 'sentinel:rules';

    protected $description = 'List all available Sentinel Audit security rules and their enabled status';

    public function handle(): int
    {
        $config = is_array(config('sentinel')) ? Config::fromArray(config('sentinel')) : new Config();
        $registry = DefaultRuleSet::createRegistry($config);

        $rows = [];
        foreach ($registry->all() as $rule) {
            $rows[] = [
                $rule->id(),
                $rule->category()->value,
                strtoupper($rule->defaultSeverity()->value),
                $config->isRuleEnabled($rule) ? 'ENABLED' : 'IGNORED',
                $rule->cwe() ?? '-',
                $rule->title(),
            ];
        }

        $this->table(['Rule ID', 'Pack', 'Severity', 'Status', 'CWE', 'Title'], $rows);

        return self::SUCCESS;
    }
}
