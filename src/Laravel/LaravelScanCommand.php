<?php

declare(strict_types=1);

namespace SentinelAudit\Laravel;

use Illuminate\Console\Command;
use SentinelAudit\Collectors\FileTargetCollector;
use SentinelAudit\Collectors\LiveHttpCollector;
use SentinelAudit\Config\Config;
use SentinelAudit\Config\ConfigLoader;
use SentinelAudit\Core\BaselineManager;
use SentinelAudit\Core\ScannerEngine;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Reporters\CliReporter;
use SentinelAudit\Reporters\JsonReporter;
use SentinelAudit\Reporters\SarifReporter;
use SentinelAudit\Rules\DefaultRuleSet;

final class LaravelScanCommand extends Command
{
    protected $signature = 'sentinel:scan
        {path?* : Directories or files to scan (defaults to project base path)}
        {--url= : Live site URL to crawl and audit (DAST)}
        {--runtime : Also inspect live Laravel routes, config, and Eloquent models}
        {--config= : Path to sentinel.json or sentinel.php}
        {--format=cli : Output format: cli, json, or sarif}
        {--output= : Write report output to a file path}
        {--severity= : Minimum severity to display (info, low, medium, high, critical)}
        {--fail-on= : Minimum severity that triggers a non-zero exit code}
        {--only= : Comma-separated packs to run (e.g. forms-db,secrets-config)}
        {--exclude-rule=* : Rule IDs to skip for this run}
        {--no-compiled : Skip compiled static build folders (dist/, build/, public/build/)}
        {--include-tests : Include tests/ and test/ directories (excluded by default)}
        {--no-php-runtime : Skip auditing the local PHP interpreter version against known PHP CVEs}
        {--baseline= : Path to baseline file of ignored findings}
        {--generate-baseline= : Save current findings as a new baseline JSON file}';

    protected $description = 'Run Sentinel Audit security vulnerability scanner across code, compiled assets, Laravel runtime, and live URLs';

    public function handle(): int
    {
        $configOption = $this->option('config');
        $basePath = $this->laravel->basePath();

        if (is_string($configOption) && $configOption !== '') {
            $config = (new ConfigLoader())->load($configOption, $basePath);
        } elseif (is_array(config('sentinel'))) {
            $config = Config::fromArray(config('sentinel'));
        } else {
            $config = (new ConfigLoader())->load(null, $basePath);
        }

        if (is_string($this->option('severity')) && $this->option('severity') !== '') {
            $config->minSeverity = Severity::fromString((string) $this->option('severity'));
        }
        if (is_string($this->option('fail-on')) && $this->option('fail-on') !== '') {
            $config->failOn = Severity::fromString((string) $this->option('fail-on'));
        }
        if ((bool) $this->option('no-compiled')) {
            $config->includeCompiled = false;
        }
        if ((bool) $this->option('include-tests')) {
            $config->exclude = array_values(array_filter(
                $config->exclude,
                static fn (string $pattern): bool => !in_array($pattern, ['tests/**', 'test/**'], true)
            ));
        }
        if (is_string($this->option('only')) && $this->option('only') !== '') {
            $config->onlyPacks = array_values(array_filter(array_map('trim', explode(',', strtolower((string) $this->option('only'))))));
        }
        foreach ((array) $this->option('exclude-rule') as $excluded) {
            $config->ignoreRules[] = strtoupper((string) $excluded);
        }
        if (is_string($this->option('baseline')) && $this->option('baseline') !== '') {
            $config->baseline = (string) $this->option('baseline');
        }

        $targets = [];
        $collectorErrors = [];
        $url = $this->option('url');
        $paths = (array) $this->argument('path');

        if ($paths === [] && (!is_string($url) || $url === '')) {
            $paths = [$basePath];
        }

        if ($paths !== []) {
            $collected = (new FileTargetCollector())->collect(array_map('strval', $paths), $config);
            $targets = array_merge($targets, $collected['targets']);
            $collectorErrors = array_merge($collectorErrors, $collected['errors']);
        }

        if ((bool) $this->option('runtime')) {
            $targets[] = (new LaravelRuntimeCollector())->collect($this->laravel);
        } elseif ($paths !== [] && !(bool) $this->option('no-php-runtime')) {
            $targets[] = ScanTarget::phpRuntime();
        }

        if (is_string($url) && $url !== '') {
            $liveCollected = (new LiveHttpCollector())->collect($url, $config);
            $targets = array_merge($targets, $liveCollected['targets']);
            $collectorErrors = array_merge($collectorErrors, $liveCollected['errors']);
        }

        $registry = DefaultRuleSet::createRegistry($config);
        $engine = new ScannerEngine($registry);
        $result = $engine->scan($targets, $config, $basePath, $collectorErrors);

        $genBaseline = $this->option('generate-baseline');
        if (is_string($genBaseline) && $genBaseline !== '') {
            (new BaselineManager())->save($genBaseline, $result->findings);
            $this->info(sprintf('Saved baseline with %d finding(s) to %s', count($result->findings), $genBaseline));
        }

        $format = strtolower((string) $this->option('format'));
        switch ($format) {
            case 'json':
                $reporter = new JsonReporter();
                break;
            case 'sarif':
                $reporter = new SarifReporter($registry);
                break;
            default:
                $reporter = new CliReporter($this->output->isDecorated());
                break;
        }

        $rendered = $reporter->render($result);
        $outputFile = $this->option('output');
        if (is_string($outputFile) && $outputFile !== '') {
            file_put_contents($outputFile, $rendered);
            $this->info(sprintf('Report written to %s (%s)', $outputFile, $format));
        } else {
            $this->output->write($rendered);
        }

        return $result->hasBlockingFindings($config->failOn) ? self::FAILURE : self::SUCCESS;
    }
}
