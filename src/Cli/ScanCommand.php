<?php

declare(strict_types=1);

namespace SentinelAudit\Cli;

use SentinelAudit\Collectors\ComposerAuditCollector;
use SentinelAudit\Collectors\FileTargetCollector;
use SentinelAudit\Collectors\GitDiffResolver;
use SentinelAudit\Collectors\LiveHttpCollector;
use SentinelAudit\Collectors\LiveRouteExtractor;
use SentinelAudit\Config\Config;
use SentinelAudit\Config\ConfigLoader;
use SentinelAudit\Core\BaselineManager;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\RuleRegistry;
use SentinelAudit\Core\ScannerEngine;
use SentinelAudit\Core\ScanResult;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Reporters\CliReporter;
use SentinelAudit\Reporters\HtmlReporter;
use SentinelAudit\Reporters\JsonReporter;
use SentinelAudit\Reporters\SarifReporter;
use SentinelAudit\Rules\DefaultRuleSet;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\ConsoleOutputInterface;
use Symfony\Component\Console\Output\OutputInterface;

final class ScanCommand extends Command
{
    /** @var list<string> */
    private const CONTEXT_ONLY_FILES = [
        'bootstrap/app.php',
        'app/Http/Kernel.php',
        '.gitignore',
    ];

    protected function configure(): void
    {
        $this
            ->setName('scan')
            ->setDescription('Scan repositories, compiled static sites, and/or live URLs for security vulnerabilities')
            ->addArgument('targets', InputArgument::IS_ARRAY, 'Paths or HTTP(S) URLs to scan (defaults to configured paths or current directory)')
            ->addOption('url', 'u', InputOption::VALUE_REQUIRED | InputOption::VALUE_IS_ARRAY, 'Live site URL(s) to crawl and audit (DAST)')
            ->addOption('routes-from', null, InputOption::VALUE_REQUIRED, 'Extract safe GET routes from a local project directory (routes/api.php, routes/web.php, OpenAPI) to seed live URL scans')
            ->addOption('config', 'c', InputOption::VALUE_REQUIRED, 'Path to sentinel.json or sentinel.php configuration file')
            ->addOption('format', 'f', InputOption::VALUE_REQUIRED, 'Output format: cli, json, sarif, or html', 'cli')
            ->addOption('output', 'o', InputOption::VALUE_REQUIRED, 'Write report to file instead of stdout')
            ->addOption('summary', null, InputOption::VALUE_NONE, 'Show compact summary table instead of individual findings (CLI format)')
            ->addOption('group-by', null, InputOption::VALUE_REQUIRED, 'Group CLI findings by: none, rule, file, or severity', 'none')
            ->addOption('changed', null, InputOption::VALUE_NONE, 'Scan only files changed in the git working tree and untracked files')
            ->addOption('since', null, InputOption::VALUE_REQUIRED, 'Scan files changed since a git ref (e.g. origin/main, HEAD~3)')
            ->addOption('with-composer-audit', null, InputOption::VALUE_NONE, 'Run live "composer audit --format=json" to audit Composer dependencies')
            ->addOption('severity', 's', InputOption::VALUE_REQUIRED, 'Minimum severity to display (info, low, medium, high, critical)')
            ->addOption('fail-on', null, InputOption::VALUE_REQUIRED, 'Minimum severity that causes a non-zero exit code')
            ->addOption('only', null, InputOption::VALUE_REQUIRED, 'Comma-separated rule packs to run (e.g. forms-db,secrets-config,live-http)')
            ->addOption('only-rule', null, InputOption::VALUE_REQUIRED, 'Comma-separated specific rule IDs to run')
            ->addOption('exclude-rule', null, InputOption::VALUE_REQUIRED | InputOption::VALUE_IS_ARRAY, 'Rule ID(s) to ignore for this run')
            ->addOption('no-compiled', null, InputOption::VALUE_NONE, 'Skip scanning compiled static build folders (dist/, build/, public/build/)')
            ->addOption('include-tests', null, InputOption::VALUE_NONE, 'Include tests/ and test/ directories (excluded by default)')
            ->addOption('no-php-runtime', null, InputOption::VALUE_NONE, 'Skip auditing the local PHP interpreter version against known PHP CVEs')
            ->addOption('php-version', null, InputOption::VALUE_REQUIRED, 'Audit PHP runtime CVEs against an explicit target PHP version (e.g. 7.4.33, 7.2, 8.1.29) instead of the local PHP binary')
            ->addOption('crawl-depth', null, InputOption::VALUE_REQUIRED, 'Maximum link crawl depth for live URL scanning')
            ->addOption('max-pages', null, InputOption::VALUE_REQUIRED, 'Maximum pages to crawl for live URL scanning')
            ->addOption('header', 'H', InputOption::VALUE_REQUIRED | InputOption::VALUE_IS_ARRAY, 'Custom HTTP header for live scan (e.g. "Authorization: Bearer ...")')
            ->addOption('insecure', 'k', InputOption::VALUE_NONE, 'Skip TLS certificate verification for local/self-signed live targets')
            ->addOption('no-sensitive-probes', null, InputOption::VALUE_NONE, 'Disable sensitive path probes (/.env, /.git/HEAD, etc.) during live scans')
            ->addOption('authorized', null, InputOption::VALUE_NONE, 'Confirm you own or have explicit written consent to scan live remote URL(s) (see LEGAL.md)')
            ->addOption('baseline', null, InputOption::VALUE_REQUIRED, 'Path to baseline JSON file of acknowledged findings to ignore')
            ->addOption('generate-baseline', null, InputOption::VALUE_REQUIRED, 'Write current findings to a baseline JSON file');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $format = strtolower(trim((string) $input->getOption('format')));
        if (!in_array($format, ['cli', 'json', 'sarif', 'html'], true)) {
            throw new \InvalidArgumentException(sprintf('Unknown format "%s". Use cli, json, sarif, or html.', $format));
        }

        $groupBy = strtolower(trim((string) $input->getOption('group-by')));
        if (!in_array($groupBy, ['none', 'rule', 'file', 'severity'], true)) {
            throw new \InvalidArgumentException(sprintf(
                'Invalid --group-by value "%s". Allowed values: none, rule, file, severity.',
                $groupBy
            ));
        }

        $summaryOnly = (bool) $input->getOption('summary');
        $changedMode = (bool) $input->getOption('changed');
        $sinceRaw = $input->getOption('since');
        $sinceRef = is_string($sinceRaw) && trim($sinceRaw) !== '' ? trim($sinceRaw) : null;
        $diffMode = $changedMode || $sinceRef !== null;
        $cliComposerAudit = (bool) $input->getOption('with-composer-audit');
        $noPhpRuntime = (bool) $input->getOption('no-php-runtime');
        $cliPhpVersionRaw = $input->getOption('php-version');
        $cliPhpVersion = null;
        if ($cliPhpVersionRaw !== null) {
            $cliPhpVersion = is_string($cliPhpVersionRaw) ? trim($cliPhpVersionRaw) : '';
            if (preg_match('/^\d+\.\d+(?:\.\d+)?$/', $cliPhpVersion) !== 1) {
                $output->writeln(sprintf(
                    '<error>Invalid --php-version value "%s". Expected a PHP version such as 7.4.33, 7.2, or 8.1.29.</error>',
                    $cliPhpVersion
                ));

                return 1;
            }
        }

        $routesFromRaw = $input->getOption('routes-from');
        $routesFromDir = null;
        if ($routesFromRaw !== null) {
            $routesFromDir = is_string($routesFromRaw) ? trim($routesFromRaw) : '';
            if ($routesFromDir === '' || !is_dir($routesFromDir)) {
                $output->writeln(sprintf(
                    '<error>Invalid --routes-from directory: "%s" does not exist or is not a directory.</error>',
                    $routesFromDir
                ));

                return 1;
            }
        }

        $rawTargets = (array) $input->getArgument('targets');
        $explicitUrls = (array) $input->getOption('url');

        $explicitFilePaths = [];
        $urls = [];

        foreach ($rawTargets as $raw) {
            $str = (string) $raw;
            if (preg_match('/^https?:\/\//i', $str) === 1) {
                $urls[] = $str;
            } else {
                $explicitFilePaths[] = $str;
            }
        }
        foreach ($explicitUrls as $u) {
            $urls[] = (string) $u;
        }

        // Fail cleanly when explicit target path(s) do not exist in --changed / --since mode
        if ($diffMode && $explicitFilePaths !== []) {
            $missingPaths = [];
            foreach ($explicitFilePaths as $p) {
                if (!file_exists($p)) {
                    $missingPaths[] = $p;
                }
            }
            if ($missingPaths !== []) {
                foreach ($missingPaths as $missing) {
                    $output->writeln(sprintf('<error>Target path does not exist: %s</error>', $missing));
                }

                return 1;
            }
        }

        $filePaths = $explicitFilePaths;
        $baseDir = ($filePaths !== [] && is_dir($filePaths[0]))
            ? $filePaths[0]
            : ($filePaths !== [] && is_file($filePaths[0]) ? dirname($filePaths[0]) : (getcwd() ?: '.'));

        $configPath = $input->getOption('config');
        $explicitConfigPath = is_string($configPath) && $configPath !== '' ? $configPath : null;
        $loader = new ConfigLoader();
        $config = $loader->load($explicitConfigPath, $baseDir);

        if ($loader->lastIgnoredPhpConfig() !== null) {
            $this->writeStderr(
                $output,
                sprintf(
                    '<comment>Notice: Ignoring auto-discovered PHP config "%s"; pass --config explicitly if trusted.</comment>',
                    $loader->lastIgnoredPhpConfig()
                )
            );
        }

        if ($loader->wasAutoDiscovered() && $loader->lastLoadedPath() !== null) {
            foreach ($loader->autoDiscoveryWarnings($config) as $warning) {
                $this->writeStderr($output, sprintf('<comment>Notice: %s</comment>', $warning));
            }
        }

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
                static fn (string $pattern): bool => !in_array($pattern, ['tests/**', '**/tests/**', 'test/**', '**/test/**'], true)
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
        $cliBaseline = $input->getOption('baseline');
        $hasCliBaseline = is_string($cliBaseline) && $cliBaseline !== '';
        if ($hasCliBaseline) {
            $config->baseline = $cliBaseline;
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
        if ((bool) $input->getOption('authorized')) {
            $config->live['authorized'] = true;
        }
        foreach ((array) $input->getOption('header') as $hdr) {
            $rawHdr = (string) $hdr;
            if (preg_match('/[\r\n\0]/', $rawHdr) === 1) {
                throw new \InvalidArgumentException('Invalid --header value: CR, LF, and NUL characters are forbidden.');
            }
            $parts = explode(':', $rawHdr, 2);
            if (count($parts) !== 2 || trim($parts[0]) === '') {
                throw new \InvalidArgumentException(sprintf('Invalid --header format "%s". Expected "Name: Value".', $rawHdr));
            }
            $config->live['headers'][trim($parts[0])] = trim($parts[1]);
        }
        if ($cliComposerAudit) {
            $config->composerAudit = true;
        }
        $phpVersionFromCli = $cliPhpVersion !== null;
        if ($phpVersionFromCli) {
            $config->targetPhpVersion = $cliPhpVersion;
        } elseif ($config->targetPhpVersion !== null) {
            $config->targetPhpVersion = trim($config->targetPhpVersion);
            if (preg_match('/^\d+\.\d+(?:\.\d+)?$/', $config->targetPhpVersion) !== 1) {
                $output->writeln(sprintf(
                    '<error>Invalid target_php_version "%s". Expected a PHP version such as 7.4.33, 7.2, or 8.1.29.</error>',
                    $config->targetPhpVersion
                ));

                return 1;
            }
        }
        $targetPhpVersion = $config->targetPhpVersion;

        // Enforce explicit authorization before sending any live HTTP requests to remote domains
        if ($urls !== []) {
            $unauthorizedUrls = [];
            $hasRemoteAuthorized = false;
            foreach (array_unique($urls) as $url) {
                if (LiveHttpCollector::requiresAuthorizationConfirmation($url, $config)) {
                    $unauthorizedUrls[] = $url;
                } elseif (!LiveHttpCollector::isLocalTargetUrl($url)) {
                    $hasRemoteAuthorized = true;
                }
            }

            if ($unauthorizedUrls !== []) {
                $output->writeln('<error>Authorization Required — Live Remote Scan Blocked</error>');
                $output->writeln('Sentinel Audit will not scan remote domains without explicit confirmation of ownership or written consent:');
                foreach ($unauthorizedUrls as $blockedUrl) {
                    $output->writeln('  - ' . $blockedUrl);
                }
                $output->writeln('');
                $output->writeln('By passing <info>--authorized</info> (or setting <info>"live": { "authorized": true }</info> with <info>--config</info>),');
                $output->writeln('you confirm that you own these target(s) or hold explicit prior written permission to test them.');
                $output->writeln('Unauthorized scanning may violate applicable laws (e.g., UK Computer Misuse Act 1990 / US CFAA). See LEGAL.md.');

                return 1;
            }

            if ($hasRemoteAuthorized && $format === 'cli') {
                $output->writeln('<comment>Notice: Authorized live DAST scan confirmed for remote target(s). Only scan systems you own or have written consent to test (LEGAL.md).</comment>');
            }
        }

        if ($filePaths === [] && $urls === []) {
            $filePaths = $config->paths !== [] ? $config->paths : ['.'];
        }

        $genBaselineRaw = $input->getOption('generate-baseline');
        $genBaseline = is_string($genBaselineRaw) && trim($genBaselineRaw) !== '' ? trim($genBaselineRaw) : null;

        if ($diffMode && $genBaseline !== null) {
            $this->writeStderr(
                $output,
                '<comment>Warning: Combining --changed/--since with --generate-baseline writes a partial baseline containing only findings from changed files, which may omit unchanged files.</comment>'
            );
        }

        $targets = [];
        $collectorErrors = [];
        $rootDir = realpath($baseDir) ?: $baseDir;
        $reportOnlyPaths = null;

        if ($diffMode) {
            $resolver = new GitDiffResolver();
            $includeWorkingTree = $changedMode || $sinceRef === null;
            $diff = $resolver->resolve($baseDir, $includeWorkingTree, $sinceRef);
            $rootDir = $diff['repoRoot'];
            $changedFiles = $this->filterChangedFilesByExplicitPaths($diff['files'], $explicitFilePaths);

            $collected = $resolver->collectTargets($rootDir, $changedFiles, $config, true);
            $targets = array_merge($targets, $collected['targets']);
            $collectorErrors = array_merge($collectorErrors, $collected['errors']);

            $reportOnlyPaths = [];
            foreach ($collected['targets'] as $t) {
                $reportOnlyPaths[] = $t->relativePath;
            }

            $hasRuntimeOrInfraChange = false;
            foreach ($changedFiles as $cf) {
                if (GitDiffResolver::isRuntimeOrInfraFile($cf)) {
                    $hasRuntimeOrInfraChange = true;
                    break;
                }
            }

            if (($hasRuntimeOrInfraChange || $targetPhpVersion !== null) && !$noPhpRuntime) {
                $phpRuntimeTarget = $this->buildPhpRuntimeTarget($targetPhpVersion, $phpVersionFromCli);
                $targets[] = $phpRuntimeTarget;
                $reportOnlyPaths[] = $phpRuntimeTarget->relativePath;
                $this->emitLegacyPhpWarningIfNeeded($output, $targetPhpVersion ?? PHP_VERSION);
            }

            if ($cliComposerAudit || ($config->composerAudit && $hasRuntimeOrInfraChange)) {
                $auditCollected = (new ComposerAuditCollector())->collect($rootDir);
                foreach ($auditCollected['targets'] as $auditTarget) {
                    $targets[] = $auditTarget;
                    $reportOnlyPaths[] = $auditTarget->relativePath;
                }
                $collectorErrors = array_merge($collectorErrors, $auditCollected['errors']);
            }

            // Add lightweight context-only files (not added to $reportOnlyPaths) BEFORE route seeding
            // so custom apiPrefix in bootstrap/app.php is available when routes/api.php changed in a PR.
            $contextAbsFiles = [];
            $reportedLookup = array_fill_keys($reportOnlyPaths, true);
            foreach (self::CONTEXT_ONLY_FILES as $relContext) {
                if (isset($reportedLookup[$relContext])) {
                    continue;
                }
                $absContext = $rootDir . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $relContext);
                if (is_file($absContext)) {
                    $contextAbsFiles[] = $absContext;
                }
            }
            if ($contextAbsFiles !== []) {
                $contextCollected = $resolver->collectTargets($rootDir, $contextAbsFiles, $config, false);
                $targets = array_merge($targets, $contextCollected['targets']);
            }

            if ($urls !== []) {
                $seedRoutes = $this->collectSeedRoutes($targets, $routesFromDir, $config);
                $liveCollector = new LiveHttpCollector();
                foreach (array_unique($urls) as $url) {
                    $liveCollected = $liveCollector->collect($url, $config, $seedRoutes);
                    foreach ($liveCollected['targets'] as $liveTarget) {
                        $targets[] = $liveTarget;
                        $reportOnlyPaths[] = $liveTarget->relativePath;
                    }
                    $collectorErrors = array_merge($collectorErrors, $liveCollected['errors']);
                }
            }

            $registry = DefaultRuleSet::createRegistry($config);

            if ($reportOnlyPaths === []) {
                if ($genBaseline !== null) {
                    $resolvedGenBaseline = $this->resolvePathAgainstRoot($genBaseline, $rootDir);
                    (new BaselineManager())->save($resolvedGenBaseline, []);
                    $this->writeStderr($output, sprintf('<info>Saved baseline with 0 finding(s) to %s</info>', $resolvedGenBaseline));
                }

                $outputPath = $input->getOption('output');
                if ($format === 'cli' && (!is_string($outputPath) || $outputPath === '')) {
                    $output->writeln('<info>No changed scannable files detected. Nothing to audit.</info>');
                    foreach ($collectorErrors as $err) {
                        $output->writeln('<comment>Warning: ' . $err . '</comment>');
                    }

                    return 0;
                }

                $emptyResult = new ScanResult([], 0, 0, 0, 0.0, $collectorErrors, []);
                $this->emitReport($emptyResult, $format, $registry, $output, $outputPath, $summaryOnly, $groupBy);

                return 0;
            }
        } else {
            if ($filePaths !== []) {
                $collected = (new FileTargetCollector())->collect($filePaths, $config);
                $targets = array_merge($targets, $collected['targets']);
                $collectorErrors = array_merge($collectorErrors, $collected['errors']);
                $rootDir = $collected['rootDir'];

                if (!$noPhpRuntime) {
                    $targets[] = $this->buildPhpRuntimeTarget($targetPhpVersion, $phpVersionFromCli);
                    $this->emitLegacyPhpWarningIfNeeded($output, $targetPhpVersion ?? PHP_VERSION);
                }

                if ($config->composerAudit) {
                    $auditCollected = (new ComposerAuditCollector())->collect($rootDir);
                    $targets = array_merge($targets, $auditCollected['targets']);
                    $collectorErrors = array_merge($collectorErrors, $auditCollected['errors']);
                }
            } else {
                if ($targetPhpVersion !== null && !$noPhpRuntime) {
                    $targets[] = $this->buildPhpRuntimeTarget($targetPhpVersion, $phpVersionFromCli);
                    $this->emitLegacyPhpWarningIfNeeded($output, $targetPhpVersion);
                }
                if ($cliComposerAudit) {
                    $auditCollected = (new ComposerAuditCollector())->collect($rootDir);
                    $targets = array_merge($targets, $auditCollected['targets']);
                    $collectorErrors = array_merge($collectorErrors, $auditCollected['errors']);
                }
            }

            if ($urls !== []) {
                $seedRoutes = $this->collectSeedRoutes($targets, $routesFromDir, $config);
                $liveCollector = new LiveHttpCollector();
                foreach (array_unique($urls) as $url) {
                    $liveCollected = $liveCollector->collect($url, $config, $seedRoutes);
                    $targets = array_merge($targets, $liveCollected['targets']);
                    $collectorErrors = array_merge($collectorErrors, $liveCollected['errors']);
                }
            }

            $registry = DefaultRuleSet::createRegistry($config);
        }

        // Resolve relative baseline path against $rootDir (not CWD) when scanning another directory
        if ($config->baseline !== null) {
            $config->baseline = $this->resolveBaselineReadPath($config->baseline, $rootDir, $hasCliBaseline);
        }

        $engine = new ScannerEngine($registry);

        if ($genBaseline !== null) {
            $baselineManager = new BaselineManager();
            $existingFingerprints = $config->baseline !== null
                ? $baselineManager->load($config->baseline)
                : [];

            // Scan WITHOUT applying existing baseline so newly generated baseline includes all current
            // unfiltered findings (preserving existing baseline entries rather than wiping them).
            $unfilteredConfig = clone $config;
            $unfilteredConfig->baseline = null;
            $unfilteredResult = $engine->scan($targets, $unfilteredConfig, $rootDir, $collectorErrors, $reportOnlyPaths);

            $resolvedGenBaseline = $this->resolvePathAgainstRoot($genBaseline, $rootDir);
            $baselineManager->save($resolvedGenBaseline, $unfilteredResult->findings);
            $this->writeStderr(
                $output,
                sprintf('<info>Saved baseline with %d finding(s) to %s</info>', count($unfilteredResult->findings), $resolvedGenBaseline)
            );

            $result = $existingFingerprints !== []
                ? $this->applyBaselineFilter($unfilteredResult, $existingFingerprints)
                : $unfilteredResult;
        } else {
            $result = $engine->scan($targets, $config, $rootDir, $collectorErrors, $reportOnlyPaths);
        }

        $this->emitReport(
            $result,
            $format,
            $registry,
            $output,
            $input->getOption('output'),
            $summaryOnly,
            $groupBy
        );

        return $result->hasBlockingFindings($config->failOn) ? 1 : 0;
    }

    /**
     * @param list<ScanTarget> $existingTargets
     * @return list<array{path: string, source: string, route_source: ?string, route_group: string}>
     */
    private function collectSeedRoutes(array $existingTargets, ?string $routesFromDir, Config $config): array
    {
        $maxRoutes = max(0, (int) ($config->live['max_discovered_routes'] ?? 25));
        if ($maxRoutes === 0) {
            return [];
        }

        $probeParameterized = (bool) ($config->live['probe_parameterized_routes'] ?? true);
        $extractor = new LiveRouteExtractor();
        $merged = [];
        $seen = [];

        if ($existingTargets !== []) {
            foreach ($extractor->extractFromTargets($existingTargets, $maxRoutes, $probeParameterized) as $entry) {
                if (!isset($seen[$entry['path']])) {
                    $seen[$entry['path']] = true;
                    $merged[] = $entry;
                }
            }
        }

        if ($routesFromDir !== null) {
            foreach ($extractor->extractFromDirectory($routesFromDir, $config, $maxRoutes, $probeParameterized) as $entry) {
                if (!isset($seen[$entry['path']])) {
                    $seen[$entry['path']] = true;
                    $merged[] = $entry;
                }
            }
        }

        return array_slice($merged, 0, $maxRoutes);
    }

    private function buildPhpRuntimeTarget(?string $targetPhpVersion, bool $fromCli): ScanTarget
    {
        if ($targetPhpVersion !== null) {
            return ScanTarget::phpRuntime(
                $targetPhpVersion,
                'external',
                [],
                $fromCli ? 'cli:--php-version' : 'config:target_php_version'
            );
        }

        return ScanTarget::phpRuntime();
    }

    private function emitLegacyPhpWarningIfNeeded(OutputInterface $output, string $phpVersion): void
    {
        if (preg_match('/^(\d+)\.(\d+)/', trim($phpVersion), $m) !== 1) {
            return;
        }

        $major = (int) $m[1];
        $minor = (int) $m[2];
        if ($major < 8 || ($major === 8 && $minor < 2)) {
            $this->writeStderr(
                $output,
                sprintf(
                    '<error>WARNING: Legacy PHP %s detected — upgrade to PHP 8.2+ (>= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1).</error>',
                    $phpVersion
                )
            );
        }
    }

    /**
     * @param list<string> $changedFiles
     * @param list<string> $explicitPaths
     * @return list<string>
     */
    private function filterChangedFilesByExplicitPaths(array $changedFiles, array $explicitPaths): array
    {
        if ($explicitPaths === []) {
            return $changedFiles;
        }

        $dirPrefixes = [];
        $exactFiles = [];
        foreach ($explicitPaths as $path) {
            $real = realpath($path);
            if ($real === false) {
                continue;
            }
            $norm = str_replace('\\', '/', $real);
            if (is_dir($real)) {
                $dirPrefixes[] = rtrim($norm, '/') . '/';
            } elseif (is_file($real)) {
                $exactFiles[$norm] = true;
            }
        }

        if ($dirPrefixes === [] && $exactFiles === []) {
            return [];
        }

        $filtered = [];
        foreach ($changedFiles as $file) {
            $normFile = str_replace('\\', '/', realpath($file) ?: $file);
            if (isset($exactFiles[$normFile])) {
                $filtered[] = $file;
                continue;
            }
            foreach ($dirPrefixes as $prefix) {
                if (str_starts_with($normFile, $prefix)) {
                    $filtered[] = $file;
                    break;
                }
            }
        }

        return $filtered;
    }

    /**
     * @param array<string, bool> $baselineFingerprints
     */
    private function applyBaselineFilter(ScanResult $unfiltered, array $baselineFingerprints): ScanResult
    {
        $kept = [];
        $breakdown = $unfiltered->suppressedBreakdown;
        $details = $unfiltered->suppressedDetails;

        foreach ($unfiltered->findings as $finding) {
            if (isset($baselineFingerprints[$finding->fingerprint()])) {
                $breakdown['baseline'] = ($breakdown['baseline'] ?? 0) + 1;
                $details[] = [
                    'rule_id' => $finding->ruleId,
                    'target' => $finding->target,
                    'line' => $finding->line,
                    'source' => 'baseline',
                    'reason' => null,
                ];
                continue;
            }
            $kept[] = $finding;
        }

        $totalSuppressed = ($breakdown['inline'] ?? 0) + ($breakdown['baseline'] ?? 0) + ($breakdown['config'] ?? 0);

        return new ScanResult(
            $kept,
            $unfiltered->targetsScanned,
            $unfiltered->rulesExecuted,
            $totalSuppressed,
            $unfiltered->durationSeconds,
            $unfiltered->errors,
            $unfiltered->scannedTargets,
            $breakdown,
            $details
        );
    }

    private function resolvePathAgainstRoot(string $path, string $rootDir): string
    {
        if ($this->isAbsolutePath($path)) {
            return $path;
        }

        return rtrim($rootDir, "/\\") . DIRECTORY_SEPARATOR . ltrim($path, "/\\");
    }

    private function resolveBaselineReadPath(string $path, string $rootDir, bool $fromCli): string
    {
        if ($this->isAbsolutePath($path)) {
            return $path;
        }

        $underRoot = $this->resolvePathAgainstRoot($path, $rootDir);
        if (is_file($underRoot)) {
            return $underRoot;
        }

        if ($fromCli && is_file($path)) {
            return $path;
        }

        return $underRoot;
    }

    private function isAbsolutePath(string $path): bool
    {
        return str_starts_with($path, '/')
            || str_starts_with($path, '\\')
            || (strlen($path) >= 3 && ctype_alpha($path[0]) && $path[1] === ':' && ($path[2] === '/' || $path[2] === '\\'));
    }

    private function writeStderr(OutputInterface $output, string $message): void
    {
        if ($output instanceof ConsoleOutputInterface) {
            $output->getErrorOutput()->writeln($message);
        }
    }

    /**
     * @param mixed $outputPath
     */
    private function emitReport(
        ScanResult $result,
        string $format,
        RuleRegistry $registry,
        OutputInterface $output,
        $outputPath,
        bool $summaryOnly,
        string $groupBy
    ): void {
        switch ($format) {
            case 'json':
                $reporter = new JsonReporter();
                break;
            case 'sarif':
                $reporter = new SarifReporter($registry);
                break;
            case 'html':
                $reporter = new HtmlReporter($registry);
                break;
            case 'cli':
                $reporter = new CliReporter($output->isDecorated(), $summaryOnly, $groupBy);
                break;
            default:
                throw new \InvalidArgumentException(sprintf('Unknown format "%s". Use cli, json, sarif, or html.', $format));
        }

        $rendered = $reporter->render($result);
        if (is_string($outputPath) && $outputPath !== '') {
            $dir = dirname($outputPath);
            if ($dir !== '' && $dir !== '.' && !is_dir($dir)) {
                if (!@mkdir($dir, 0775, true) && !is_dir($dir)) {
                    throw new \RuntimeException(sprintf('Unable to create output directory: %s', $dir));
                }
            }
            if (@file_put_contents($outputPath, $rendered) === false) {
                throw new \RuntimeException(sprintf('Unable to write report to file: %s', $outputPath));
            }
            $output->writeln(sprintf('<info>Wrote %s report to %s</info>', strtoupper($format), $outputPath));
        } else {
            $output->write($rendered);
        }
    }
}
