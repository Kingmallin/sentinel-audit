<?php

declare(strict_types=1);

namespace SentinelAudit\Laravel;

use Illuminate\Console\Command;
use SentinelAudit\Core\RuleExplainer;
use SentinelAudit\Rules\DefaultRuleSet;

final class LaravelExplainCommand extends Command
{
    protected $signature = 'sentinel:explain
        {rule : Rule ID to explain (case-insensitive, e.g. PHP_DYNAMIC_DB_QUERY)}
        {--config= : Path to sentinel.json or sentinel.php}
        {--json : Output structured rule explanation as JSON}';

    protected $description = 'Show detailed documentation, examples, and active config status for a Sentinel Audit security rule';

    public function handle(): int
    {
        $ruleId = trim((string) $this->argument('rule'));
        $configOption = $this->option('config');
        $asJson = (bool) $this->option('json');
        $explicitConfigPath = is_string($configOption) && $configOption !== '' ? $configOption : null;
        $config = SentinelServiceProvider::resolveConfig($this->laravel, $explicitConfigPath);

        $registry = DefaultRuleSet::createRegistry($config);
        $explainer = new RuleExplainer();

        $doc = $explainer->explain($ruleId, $registry, $config, $this->resolveBundledDocsDir());
        if ($doc === null) {
            $suggestions = $explainer->suggestClosest($ruleId, $registry, 3);
            if ($asJson) {
                $this->line(json_encode([
                    'error' => sprintf('Unknown rule "%s".', $ruleId),
                    'suggestions' => $suggestions,
                ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR));

                return 1;
            }

            $this->error(sprintf('Unknown rule "%s".', $ruleId));
            if ($suggestions !== []) {
                $this->line('Did you mean:');
                foreach ($suggestions as $candidate) {
                    $this->line('  - ' . $candidate);
                }
            }

            return 1;
        }

        if ($asJson) {
            $this->line(json_encode($doc, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR));

            return 0;
        }

        $this->line('');
        $this->info(sprintf('%s — %s', $doc['id'], $doc['title']));
        $this->line(str_repeat('─', 72));
        $this->line(sprintf('Pack:      %s (%s)', $doc['category_label'], $doc['category']));
        $this->line(sprintf('Severity:  %s', strtoupper($doc['severity'])));
        $this->line(sprintf('Status:    %s', $doc['enabled'] ? 'ENABLED' : 'DISABLED'));

        if ($doc['cwe'] !== null) {
            $cweLine = $doc['cwe_url'] !== null
                ? sprintf('%s (%s)', $doc['cwe'], $doc['cwe_url'])
                : $doc['cwe'];
            $this->line('CWE:       ' . $cweLine);
        }

        if ($doc['owasp'] !== null) {
            $owaspLine = $doc['owasp_url'] !== null
                ? sprintf('OWASP %s (%s)', $doc['owasp'], $doc['owasp_url'])
                : 'OWASP ' . $doc['owasp'];
            $this->line('OWASP:     ' . $owaspLine);
        }

        $this->line('');
        $this->comment('Description:');
        $this->line('  ' . $doc['description']);

        if ($doc['what_it_catches'] !== $doc['description']) {
            $this->line('');
            $this->comment('What it catches:');
            foreach (explode("\n", $doc['what_it_catches']) as $line) {
                $this->line('  ' . $line);
            }
        }

        if ($doc['vulnerable_example'] !== null && $doc['vulnerable_example'] !== '') {
            $this->line('');
            $this->comment('Vulnerable example:');
            foreach (explode("\n", $doc['vulnerable_example']) as $line) {
                $this->line('  ' . $line);
            }
        }

        if ($doc['safe_example'] !== null && $doc['safe_example'] !== '') {
            $this->line('');
            $this->comment('Safe example:');
            foreach (explode("\n", $doc['safe_example']) as $line) {
                $this->line('  ' . $line);
            }
        }

        if ($doc['options'] !== []) {
            $this->line('');
            $this->comment('Active options:');
            $optsJson = json_encode($doc['options'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
            foreach (explode("\n", $optsJson) as $line) {
                $this->line('  ' . $line);
            }
        }

        $this->line('');
        $this->comment('Inline suppression:');
        $this->line('  ' . $doc['ignore_example']);
        $this->line('');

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
