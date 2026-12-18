<?php

declare(strict_types=1);

namespace SentinelAudit\Cli;

use SentinelAudit\Config\ConfigLoader;
use SentinelAudit\Core\RuleExplainer;
use SentinelAudit\Rules\DefaultRuleSet;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

final class ExplainCommand extends Command
{
    protected function configure(): void
    {
        $this
            ->setName('explain')
            ->setDescription('Show detailed documentation, examples, and active config status for a security rule')
            ->addArgument('rule', InputArgument::REQUIRED, 'Rule ID to explain (case-insensitive, e.g. PHP_DYNAMIC_DB_QUERY)')
            ->addOption('config', 'c', InputOption::VALUE_REQUIRED, 'Path to sentinel.json or sentinel.php configuration file')
            ->addOption('json', null, InputOption::VALUE_NONE, 'Output structured rule explanation as JSON');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $ruleId = trim((string) $input->getArgument('rule'));
        $configPath = $input->getOption('config');
        $asJson = (bool) $input->getOption('json');

        $config = (new ConfigLoader())->load(
            is_string($configPath) && $configPath !== '' ? $configPath : null
        );
        $registry = DefaultRuleSet::createRegistry($config);
        $explainer = new RuleExplainer();

        $doc = $explainer->explain($ruleId, $registry, $config, $this->resolveBundledDocsDir());
        if ($doc === null) {
            $suggestions = $explainer->suggestClosest($ruleId, $registry, 3);
            if ($asJson) {
                $output->writeln(json_encode([
                    'error' => sprintf('Unknown rule "%s".', $ruleId),
                    'suggestions' => $suggestions,
                ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR));

                return 1;
            }

            $output->writeln(sprintf('<error>Unknown rule "%s".</error>', $ruleId));
            if ($suggestions !== []) {
                $output->writeln('Did you mean:');
                foreach ($suggestions as $candidate) {
                    $output->writeln('  - ' . $candidate);
                }
            }

            return 1;
        }

        if ($asJson) {
            $output->writeln(json_encode($doc, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR));

            return 0;
        }

        $output->writeln('');
        $output->writeln(sprintf('<info>%s</info> — %s', $doc['id'], $doc['title']));
        $output->writeln(str_repeat('─', 72));
        $output->writeln(sprintf('Pack:      %s (%s)', $doc['category_label'], $doc['category']));
        $output->writeln(sprintf('Severity:  %s', strtoupper($doc['severity'])));
        $output->writeln(sprintf('Status:    %s', $doc['enabled'] ? '<info>ENABLED</info>' : '<comment>DISABLED</comment>'));

        if ($doc['cwe'] !== null) {
            $cweLine = $doc['cwe_url'] !== null
                ? sprintf('%s (%s)', $doc['cwe'], $doc['cwe_url'])
                : $doc['cwe'];
            $output->writeln('CWE:       ' . $cweLine);
        }

        if ($doc['owasp'] !== null) {
            $owaspLine = $doc['owasp_url'] !== null
                ? sprintf('OWASP %s (%s)', $doc['owasp'], $doc['owasp_url'])
                : 'OWASP ' . $doc['owasp'];
            $output->writeln('OWASP:     ' . $owaspLine);
        }

        $output->writeln('');
        $output->writeln('<comment>Description:</comment>');
        $output->writeln('  ' . $doc['description']);

        if ($doc['what_it_catches'] !== $doc['description']) {
            $output->writeln('');
            $output->writeln('<comment>What it catches:</comment>');
            foreach (explode("\n", $doc['what_it_catches']) as $line) {
                $output->writeln('  ' . $line);
            }
        }

        if ($doc['vulnerable_example'] !== null && $doc['vulnerable_example'] !== '') {
            $output->writeln('');
            $output->writeln('<comment>Vulnerable example:</comment>');
            foreach (explode("\n", $doc['vulnerable_example']) as $line) {
                $output->writeln('  ' . $line);
            }
        }

        if ($doc['safe_example'] !== null && $doc['safe_example'] !== '') {
            $output->writeln('');
            $output->writeln('<comment>Safe example:</comment>');
            foreach (explode("\n", $doc['safe_example']) as $line) {
                $output->writeln('  ' . $line);
            }
        }

        if ($doc['options'] !== []) {
            $output->writeln('');
            $output->writeln('<comment>Active options:</comment>');
            $optsJson = json_encode($doc['options'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
            foreach (explode("\n", $optsJson) as $line) {
                $output->writeln('  ' . $line);
            }
        }

        $output->writeln('');
        $output->writeln('<comment>Inline suppression:</comment>');
        $output->writeln('  ' . $doc['ignore_example']);
        $output->writeln('');

        return 0;
    }

    private function resolveBundledDocsDir(): ?string
    {
        if (class_exists(\Phar::class)) {
            $pharRoot = \Phar::running(true);
            if ($pharRoot !== '') {
                $pharDocs = rtrim($pharRoot, '/') . '/docs/vulnerabilities';
                if (is_dir($pharDocs)) {
                    return $pharDocs;
                }
            }
        }

        $localDocs = dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'docs' . DIRECTORY_SEPARATOR . 'vulnerabilities';

        return is_dir($localDocs) ? $localDocs : null;
    }
}
