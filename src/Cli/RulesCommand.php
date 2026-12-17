<?php

declare(strict_types=1);

namespace SentinelAudit\Cli;

use SentinelAudit\Config\ConfigLoader;
use SentinelAudit\Rules\DefaultRuleSet;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

final class RulesCommand extends Command
{
    protected function configure(): void
    {
        $this
            ->setName('rules')
            ->setDescription('List all built-in and custom security rules along with their config status')
            ->addOption('config', 'c', InputOption::VALUE_REQUIRED, 'Path to sentinel.json or sentinel.php')
            ->addOption('pack', 'p', InputOption::VALUE_REQUIRED, 'Filter rules by pack (forms-db, auth-access, secrets-config, php-laravel, vue-frontend, live-http, custom)')
            ->addOption('json', null, InputOption::VALUE_NONE, 'Output rule list as JSON');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $configPath = $input->getOption('config');
        $config = (new ConfigLoader())->load(
            is_string($configPath) && $configPath !== '' ? $configPath : null
        );

        $registry = DefaultRuleSet::createRegistry($config);
        $packFilter = $input->getOption('pack');
        $packFilter = is_string($packFilter) && $packFilter !== '' ? strtolower(trim($packFilter)) : null;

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
                $enabled ? '<info>ENABLED</info>' : '<comment>IGNORED</comment>',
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

        if ((bool) $input->getOption('json')) {
            $output->writeln(json_encode($jsonItems, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR));

            return Command::SUCCESS;
        }

        $table = new Table($output);
        $table
            ->setHeaders(['Rule ID', 'Pack', 'Severity', 'Status', 'CWE', 'Title'])
            ->setRows($rows);
        $table->render();

        $output->writeln(sprintf('<info>Total rules: %d</info>', count($rows)));

        return Command::SUCCESS;
    }
}
