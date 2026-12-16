<?php

declare(strict_types=1);

namespace SentinelAudit\Cli;

use SentinelAudit\Collectors\FileTargetCollector;
use SentinelAudit\Collectors\LiveHttpCollector;
use SentinelAudit\Config\ConfigLoader;
use SentinelAudit\Core\BaselineManager;
use SentinelAudit\Core\ScannerEngine;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Reporters\CliReporter;
use SentinelAudit\Reporters\JsonReporter;
use SentinelAudit\Reporters\SarifReporter;
use SentinelAudit\Rules\DefaultRuleSet;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

final class ScanCommand extends Command
{
    protected function configure(): void
    {
        $this
            ->setName('scan')
            ->setDescription('Scan repositories, compiled static sites, and/or live URLs for security vulnerabilities')
            ->addArgument('targets', InputArgument::IS_ARRAY, 'Paths or HTTP(S) URLs to scan (defaults to configured paths or current directory)')
            ->addOption('url', 'u', InputOption::VALUE_REQUIRED | InputOption::VALUE_IS_ARRAY, 'Live site URL(s) to crawl and audit (DAST)')
            ->addOption('config', 'c', InputOption::VALUE_REQUIRED, 'Path to sentinel.json or sentinel.php configuration file')
            ->addOption('format', 'f', InputOption::VALUE_REQUIRED, 'Output format: cli, json, or sarif', 'cli')
            ->addOption('output', 'o', InputOption::VALUE_REQUIRED, 'Write report to file instead of stdout')
            ->addOption('severity', 's', InputOption::VALUE_REQUIRED, 'Minimum severity to display (info, low, medium, high, critical)')
            ->addOption('fail-on', null, InputOption::VALUE_REQUIRED, 'Minimum severity that causes a non-zero exit code')
            ->addOption('only', null, InputOption::VALUE_REQUIRED, 'Comma-separated rule packs to run (e.g. forms-db,secrets-config,live-http)')
            ->addOption('only-rule', null, InputOption::VALUE_REQUIRED, 'Comma-separated specific rule IDs to run')
            ->addOption('exclude-rule', null, InputOption::VALUE_REQUIRED | InputOption::VALUE_IS_ARRAY, 'Rule ID(s) to ignore for this run')
            ->addOption('no-compiled', null, InputOption::VALUE_NONE, 'Skip scanning compiled static build folders (dist/, build/, public/build/)')
            ->addOption('include-tests', null, InputOption::VALUE_NONE, 'Include tests/ and test/ directories (excluded by default)')
            ->addOption('no-php-runtime', null, InputOption::VALUE_NONE, 'Skip auditing the local PHP interpreter version against known PHP CVEs')
            ->addOption('crawl-depth', null, InputOption::VALUE_REQUIRED, 'Maximum link crawl depth for live URL scanning')
            ->addOption('max-pages', null, InputOption::VALUE_REQUIRED, 'Maximum pages to crawl for live URL scanning')
            ->addOption('header', 'H', InputOption::VALUE_REQUIRED | InputOption::VALUE_IS_ARRAY, 'Custom HTTP header for live scan (e.g. "Authorization: Bearer ...")')
            ->addOption('insecure', 'k', InputOption::VALUE_NONE, 'Skip TLS certificate verification for local/self-signed live targets')
            ->addOption('no-sensitive-probes', null, InputOption::VALUE_NONE, 'Disable sensitive path probes (/.env, /.git/HEAD, etc.) during live scans')
            ->addOption('baseline', null, InputOption::VALUE_REQUIRED, 'Path to baseline JSON file of acknowledged findings to ignore')
            ->addOption('generate-baseline', null, InputOption::VALUE_REQUIRED, 'Write current findings to a baseline JSON file');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $rawTargets = (array) $input->getArgument('targets');
        $explicitUrls = (array) $input->getOption('url');

        $filePaths = [];
        $urls = [];

        foreach ($rawTargets as $raw) {
            $str = (string) $raw;
            if (preg_match('/^https?:\/\//i', $str) === 1) {
                $urls[] = $str;
            } else {
                $filePaths[] = $str;
            }
        }
        foreach ($explicitUrls as $u) {
            $urls[] = (string) $u;
        }

        $baseDir = ($filePaths !== [] && is_dir($filePaths[0]))
            ? $filePaths[0]
            : (getcwd() ?: '.');

        $configPath = $input->getOption('config');
        $config = (new ConfigLoader())->load(
            is_string($configPath) && $configPath !== '' ? $configPath : null,
            $baseDir
        );

        // Apply CLI overrides
        if (is_string($input->getOption('severity')) && $input->getOption('severity') !== '') {
            $config->minSeverity = Severity::fromString((string) $input->getOption('severity'));
        }
        if (is_string($input->getOption('fail-on')) && $input->getOption('fail-on') !== '') {
            $config->failOn = Severity::fromString((string) $input->getOption('fail-on'));
        }
        if ((bool) $input->getOption('no-compiled')) {
            $config->includeCompiled = false;
        }
        if ((bool) $input->getOption('include-tests')) {
            $config->exclude = array_values(array_filter(
                $config->exclude,
                static fn (string $pattern): bool => !in_array($pattern, ['tests/**', 'test/**'], true)
            ));
        }
        if (is_string($input->getOption('only')) && $input->getOption('only') !== '') {
            $config->onlyPacks = array_values(array_filter(array_map('trim', explode(',', strtolower((string) $input->getOption('only'))))));
        }
        if (is_string($input->getOption('only-rule')) && $input->getOption('only-rule') !== '') {
            $config->onlyRules = array_values(array_filter(array_map('trim', explode(',', strtoupper((string) $input->getOption('only-rule'))))));
        }
        foreach ((array) $input->getOption('exclude-rule') as $excluded) {
            foreach (explode(',', (string) $excluded) as $part) {
                $trimmed = strtoupper(trim($part));
                if ($trimmed !== '') {
                    $config->ignoreRules[] = $trimmed;
                }
            }
        }
        if (is_string($input->getOption('baseline')) && $input->getOption('baseline') !== '') {
            $config->baseline = (string) $input->getOption('baseline');
        }
        if (is_string($input->getOption('crawl-depth')) && $input->getOption('crawl-depth') !== '') {
            $config->live['max_depth'] = (int) $input->getOption('crawl-depth');
        }
        if (is_string($input->getOption('max-pages')) && $input->getOption('max-pages') !== '') {
            $config->live['max_pages'] = (int) $input->getOption('max-pages');
        }
        if ((bool) $input->getOption('insecure')) {
            $config->live['verify_tls'] = false;
        }
        if ((bool) $input->getOption('no-sensitive-probes')) {
            $config->live['check_sensitive_paths'] = false;
        }
        foreach ((array) $input->getOption('header') as $hdr) {
            $parts = explode(':', (string) $hdr, 2);
            if (count($parts) === 2) {
                $config->live['headers'][trim($parts[0])] = trim($parts[1]);
            }
        }

        if ($filePaths === [] && $urls === []) {
            $filePaths = $config->paths !== [] ? $config->paths : ['.'];
        }

        $targets = [];
        $collectorErrors = [];
        $rootDir = $baseDir;

        if ($filePaths !== []) {
            $collected = (new FileTargetCollector())->collect($filePaths, $config);
            $targets = array_merge($targets, $collected['targets']);
            $collectorErrors = array_merge($collectorErrors, $collected['errors']);
            $rootDir = $collected['rootDir'];

            if (!(bool) $input->getOption('no-php-runtime')) {
                $targets[] = ScanTarget::phpRuntime();
            }
        }

        if ($urls !== []) {
            $liveCollector = new LiveHttpCollector();
            foreach (array_unique($urls) as $url) {
                $liveCollected = $liveCollector->collect($url, $config);
                $targets = array_merge($targets, $liveCollected['targets']);
                $collectorErrors = array_merge($collectorErrors, $liveCollected['errors']);
            }
        }

        $registry = DefaultRuleSet::createRegistry($config);
        $engine = new ScannerEngine($registry);
        $result = $engine->scan($targets, $config, $rootDir, $collectorErrors);

        $genBaseline = $input->getOption('generate-baseline');
        if (is_string($genBaseline) && $genBaseline !== '') {
            (new BaselineManager())->save($genBaseline, $result->findings);
            $output->writeln(sprintf('<info>Saved baseline with %d finding(s) to %s</info>', count($result->findings), $genBaseline));
        }

        $format = strtolower((string) $input->getOption('format'));
        switch ($format) {
            case 'json':
                $reporter = new JsonReporter();
                break;
            case 'sarif':
                $reporter = new SarifReporter($registry);
                break;
            case 'cli':
                $reporter = new CliReporter($output->isDecorated());
                break;
            default:
                throw new \InvalidArgumentException(sprintf('Unknown format "%s". Use cli, json, or sarif.', $format));
        }

        $rendered = $reporter->render($result);
        $outputPath = $input->getOption('output');
        if (is_string($outputPath) && $outputPath !== '') {
            $dir = dirname($outputPath);
            if (!is_dir($dir)) {
                mkdir($dir, 0775, true);
            }
            file_put_contents($outputPath, $rendered);
            $output->writeln(sprintf('<info>Wrote %s report to %s</info>', strtoupper($format), $outputPath));
        } else {
            $output->write($rendered);
        }

        return $result->hasBlockingFindings($config->failOn) ? Command::FAILURE : Command::SUCCESS;
    }
}
