<?php

declare(strict_types=1);

namespace SentinelAudit\Laravel;

use Illuminate\Console\Command;
use SentinelAudit\Collectors\ComposerAuditCollector;
use SentinelAudit\Collectors\FileTargetCollector;
use SentinelAudit\Collectors\GitDiffResolver;
use SentinelAudit\Collectors\LiveHttpCollector;
use SentinelAudit\Collectors\LiveRouteExtractor;
use SentinelAudit\Config\Config;
use SentinelAudit\Config\ConfigLoader;
use SentinelAudit\Core\BaselineManager;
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
use Symfony\Component\Console\Output\ConsoleOutputInterface;

final class LaravelScanCommand extends Command
{
    /** @var list<string> */
    private const CONTEXT_ONLY_FILES = [
        'bootstrap/app.php',
        'app/Http/Kernel.php',
        '.gitignore',
    ];

    protected $signature = 'sentinel:scan
        {path?* : Directories, files, or HTTP(S) URLs to scan (defaults to project base path)}
        {--url=* : Live site URL(s) to crawl and audit (DAST)}
        {--routes-from= : Extract safe GET routes from a local project directory (routes/api.php, routes/web.php, OpenAPI) to seed live URL scans}
        {--authorized : Confirm you own or have explicit written consent to scan live remote URL(s) (see LEGAL.md)}
        {--crawl-depth= : Maximum link crawl depth for live URL scanning}
        {--max-pages= : Maximum pages to crawl for live URL scanning}
        {--header=* : Custom HTTP header for live scan (e.g. "Authorization: Bearer ...")}
        {--insecure : Skip TLS certificate verification for local/self-signed live targets}
        {--no-sensitive-probes : Disable sensitive path probes (/.env, /.git/HEAD, etc.) during live scans}
        {--runtime : Also inspect live Laravel routes, config, and Eloquent models}
        {--config= : Path to sentinel.json or sentinel.php}
        {--format=cli : Output format: cli, json, sarif, or html}
        {--output= : Write report output to a file path}
        {--summary : Show compact summary table instead of individual findings (CLI format)}
        {--group-by=none : Group CLI findings by: none, rule, file, or severity}
        {--changed : Scan only files changed in the git working tree and untracked files}
        {--since= : Scan files changed since a git ref (e.g. origin/main, HEAD~3)}
        {--with-composer-audit : Run live "composer audit --format=json" to audit Composer dependencies}
        {--severity= : Minimum severity to display (info, low, medium, high, critical)}
        {--fail-on= : Minimum severity that triggers a non-zero exit code}
        {--only= : Comma-separated packs to run (e.g. forms-db,secrets-config)}
        {--only-rule= : Comma-separated specific rule IDs to run}
        {--exclude-rule=* : Rule IDs to skip for this run}
        {--no-compiled : Skip compiled static build folders (dist/, build/, public/build/)}
        {--include-tests : Include tests/ and test/ directories (excluded by default)}
        {--no-php-runtime : Skip auditing the local PHP interpreter version against known PHP CVEs}
        {--php-version= : Audit PHP runtime CVEs against an explicit target PHP version (e.g. 7.4.33, 7.2, 8.1.29) instead of the local PHP binary}
        {--baseline= : Path to baseline file of ignored findings}
        {--generate-baseline= : Save current findings as a new baseline JSON file}';

    protected $description = 'Run Sentinel Audit security vulnerability scanner across code, compiled assets, Laravel runtime, and live URLs';

    public function handle(): int
    {
        $format = strtolower(trim((string) $this->option('format')));
        if (!in_array($format, ['cli', 'json', 'sarif', 'html'], true)) {
            throw new \InvalidArgumentException(sprintf('Unknown format "%s". Use cli, json, sarif, or html.', $format));
        }

        $groupBy = strtolower(trim((string) $this->option('group-by')));
        if (!in_array($groupBy, ['none', 'rule', 'file', 'severity'], true)) {
            throw new \InvalidArgumentException(sprintf(
                'Invalid --group-by value "%s". Allowed values: none, rule, file, severity.',
                $groupBy
            ));
        }

        $summaryOnly = (bool) $this->option('summary');
        $changedMode = (bool) $this->option('changed');
        $sinceRaw = $this->option('since');
        $sinceRef = is_string($sinceRaw) && trim($sinceRaw) !== '' ? trim($sinceRaw) : null;
        $diffMode = $changedMode || $sinceRef !== null;
        $cliComposerAudit = (bool) $this->option('with-composer-audit');
        $useLaravelRuntime = (bool) $this->option('runtime');
        $noPhpRuntime = (bool) $this->option('no-php-runtime');
        $cliPhpVersionRaw = $this->option('php-version');
        $cliPhpVersion = null;
        if ($cliPhpVersionRaw !== null) {
            $cliPhpVersion = is_string($cliPhpVersionRaw) ? trim($cliPhpVersionRaw) : '';
            if (preg_match('/^\d+\.\d+(?:\.\d+)?$/', $cliPhpVersion) !== 1) {
                $this->error(sprintf(
                    'Invalid --php-version value "%s". Expected a PHP version such as 7.4.33, 7.2, or 8.1.29.',
                    $cliPhpVersion
                ));

                return 1;
            }
        }

        $routesFromRaw = $this->option('routes-from');
        $routesFromDir = null;
        if ($routesFromRaw !== null) {
            $routesFromDir = is_string($routesFromRaw) ? trim($routesFromRaw) : '';
            if ($routesFromDir === '' || !is_dir($routesFromDir)) {
                $this->error(sprintf(
                    'Invalid --routes-from directory: "%s" does not exist or is not a directory.',
                    $routesFromDir
                ));

                return 1;
            }
        }

        $configOption = $this->option('config');
        $explicitConfigPath = is_string($configOption) && $configOption !== '' ? $configOption : null;
        $basePath = $this->laravel->basePath();

        $loader = new ConfigLoader();
        $config = SentinelServiceProvider::resolveConfig($this->laravel, $explicitConfigPath, $loader);

        if ($loader->wasAutoDiscovered() && $loader->lastLoadedPath() !== null) {
            foreach ($loader->autoDiscoveryWarnings($config) as $warning) {
                $this->writeStderr(sprintf('<comment>Notice: %s</comment>', $warning));
            }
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
                static fn (string $pattern): bool => !in_array($pattern, ['tests/**', '**/tests/**', 'test/**', '**/test/**'], true)
            ));
        }
        if (is_string($this->option('only')) && $this->option('only') !== '') {
            $config->onlyPacks = array_values(array_filter(array_map('trim', explode(',', strtolower((string) $this->option('only'))))));
        }
        if (is_string($this->option('only-rule')) && $this->option('only-rule') !== '') {
            $config->onlyRules = array_values(array_filter(array_map('trim', explode(',', strtoupper((string) $this->option('only-rule'))))));
        }
        foreach ((array) $this->option('exclude-rule') as $excluded) {
            foreach (explode(',', (string) $excluded) as $part) {
                $trimmed = strtoupper(trim($part));
                if ($trimmed !== '') {
                    $config->ignoreRules[] = $trimmed;
                }
            }
        }
        $cliBaseline = $this->option('baseline');
        $hasCliBaseline = is_string($cliBaseline) && $cliBaseline !== '';
        if ($hasCliBaseline) {
            $config->baseline = $cliBaseline;
        }
        if (is_string($this->option('crawl-depth')) && $this->option('crawl-depth') !== '') {
            $config->live['max_depth'] = (int) $this->option('crawl-depth');
        }
        if (is_string($this->option('max-pages')) && $this->option('max-pages') !== '') {
            $config->live['max_pages'] = (int) $this->option('max-pages');
        }
        if ((bool) $this->option('insecure')) {
            $config->live['verify_tls'] = false;
        }
        if ((bool) $this->option('no-sensitive-probes')) {
            $config->live['check_sensitive_paths'] = false;
        }
        foreach ((array) $this->option('header') as $hdr) {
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
        if ((bool) $this->option('authorized')) {
            $config->live['authorized'] = true;
        }
        $phpVersionFromCli = $cliPhpVersion !== null;
        if ($phpVersionFromCli) {
            $config->targetPhpVersion = $cliPhpVersion;
        } elseif ($config->targetPhpVersion !== null) {
            $config->targetPhpVersion = trim($config->targetPhpVersion);
            if (preg_match('/^\d+\.\d+(?:\.\d+)?$/', $config->targetPhpVersion) !== 1) {
                $this->error(sprintf(
                    'Invalid target_php_version "%s". Expected a PHP version such as 7.4.33, 7.2, or 8.1.29.',
                    $config->targetPhpVersion
                ));

                return 1;
            }
        }
        $targetPhpVersion = $config->targetPhpVersion;

        $rawPaths = array_values(array_map('strval', (array) $this->argument('path')));
        $explicitPaths = [];
        $urls = [];
        foreach ($rawPaths as $raw) {
            if (preg_match('/^https?:\/\//i', $raw) === 1) {
                $urls[] = $raw;
            } else {
                $explicitPaths[] = $raw;
            }
        }
        foreach ((array) $this->option('url') as $u) {
            $uStr = trim((string) $u);
            if ($uStr !== '') {
                $urls[] = $uStr;
            }
        }

        if ($diffMode && $explicitPaths !== []) {
            $missingPaths = [];
            foreach ($explicitPaths as $p) {
                if (!file_exists($p)) {
                    $missingPaths[] = $p;
                }
            }
            if ($missingPaths !== []) {
                foreach ($missingPaths as $missing) {
                    $this->error(sprintf('Target path does not exist: %s', $missing));
                }

                return 1;
            }
        }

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
                $this->error('Authorization Required — Live Remote Scan Blocked');
                $this->line('Sentinel Audit will not scan remote domains without explicit confirmation of ownership or written consent:');
                foreach ($unauthorizedUrls as $blockedUrl) {
                    $this->line('  - ' . $blockedUrl);
                }
                $this->line('');
                $this->line('Re-run with --authorized (or set "live.authorized" => true in published config/sentinel.php) to confirm authorization. See LEGAL.md.');

                return 1;
            }

            if ($hasRemoteAuthorized && $format === 'cli') {
                $this->warn('Notice: Authorized live DAST scan confirmed for remote target(s). Only scan systems you own or have written consent to test (LEGAL.md).');
            }
        }

        $genBaselineRaw = $this->option('generate-baseline');
        $genBaseline = is_string($genBaselineRaw) && trim($genBaselineRaw) !== '' ? trim($genBaselineRaw) : null;

        if ($diffMode && $genBaseline !== null) {
            $this->writeStderr(
                '<comment>Warning: Combining --changed/--since with --generate-baseline writes a partial baseline containing only findings from changed files, which may omit unchanged files.</comment>'
            );
        }

        $targets = [];
        $collectorErrors = [];
        $rootDir = realpath($basePath) ?: $basePath;
        $reportOnlyPaths = null;

        if ($diffMode) {
            $gitDir = $explicitPaths !== [] ? $explicitPaths[0] : $basePath;
            $resolver = new GitDiffResolver();
            $includeWorkingTree = $changedMode || $sinceRef === null;
            $diff = $resolver->resolve($gitDir, $includeWorkingTree, $sinceRef);
            $rootDir = $diff['repoRoot'];
            $changedFiles = $this->filterChangedFilesByExplicitPaths($diff['files'], $explicitPaths);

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

            if ($useLaravelRuntime) {
                $runtimeTarget = $this->collectLaravelRuntime($noPhpRuntime, $targetPhpVersion, $phpVersionFromCli);
                $targets[] = $runtimeTarget;
                $reportOnlyPaths[] = $runtimeTarget->relativePath;
                if (!$noPhpRuntime) {
                    $this->emitLegacyPhpWarningIfNeeded($targetPhpVersion ?? PHP_VERSION);
                }
            } elseif (($hasRuntimeOrInfraChange || $targetPhpVersion !== null) && !$noPhpRuntime) {
                $phpRuntime = $this->buildPhpRuntimeTarget($targetPhpVersion, $phpVersionFromCli);
                $targets[] = $phpRuntime;
                $reportOnlyPaths[] = $phpRuntime->relativePath;
                $this->emitLegacyPhpWarningIfNeeded($targetPhpVersion ?? PHP_VERSION);
            }

            if ($cliComposerAudit || ($config->composerAudit && $hasRuntimeOrInfraChange)) {
                $auditCollected = (new ComposerAuditCollector())->collect($rootDir);
                foreach ($auditCollected['targets'] as $auditTarget) {
                    $targets[] = $auditTarget;
                    $reportOnlyPaths[] = $auditTarget->relativePath;
                }
                $collectorErrors = array_merge($collectorErrors, $auditCollected['errors']);
            }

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
                    $this->writeStderr(sprintf('<info>Saved baseline with 0 finding(s) to %s</info>', $resolvedGenBaseline));
                }

                $outputFile = $this->option('output');
                if ($format === 'cli' && (!is_string($outputFile) || $outputFile === '')) {
                    $this->info('No changed scannable files detected. Nothing to audit.');
                    foreach ($collectorErrors as $err) {
                        $this->warn($err);
                    }

                    return 0;
                }

                $emptyResult = new ScanResult([], 0, 0, 0, 0.0, $collectorErrors, []);
                $this->emitReport($emptyResult, $format, $registry, $outputFile, $summaryOnly, $groupBy);

                return 0;
            }
        } else {
            $paths = $explicitPaths;
            if ($paths === [] && $urls === []) {
                $configuredPaths = $config->paths !== [] ? $config->paths : ['.'];
                $paths = [];
                foreach ($configuredPaths as $cfgPath) {
                    $trimmed = trim((string) $cfgPath);
                    if ($trimmed === '' || $trimmed === '.' || $trimmed === './') {
                        $paths[] = $basePath;
                    } else {
                        $paths[] = $this->resolvePathAgainstRoot($trimmed, $basePath);
                    }
                }
                if ($paths === []) {
                    $paths = [$basePath];
                }
            }

            if ($paths !== []) {
                $collected = (new FileTargetCollector())->collect($paths, $config);
                $targets = array_merge($targets, $collected['targets']);
                $collectorErrors = array_merge($collectorErrors, $collected['errors']);
                $rootDir = $collected['rootDir'];
            }

            if ($useLaravelRuntime) {
                $targets[] = $this->collectLaravelRuntime($noPhpRuntime, $targetPhpVersion, $phpVersionFromCli);
                if (!$noPhpRuntime) {
                    $this->emitLegacyPhpWarningIfNeeded($targetPhpVersion ?? PHP_VERSION);
                }
            } elseif (($paths !== [] || $targetPhpVersion !== null) && !$noPhpRuntime) {
                $targets[] = $this->buildPhpRuntimeTarget($targetPhpVersion, $phpVersionFromCli);
                $this->emitLegacyPhpWarningIfNeeded($targetPhpVersion ?? PHP_VERSION);
            }

            if ($config->composerAudit && ($paths !== [] || $cliComposerAudit)) {
                $auditCollected = (new ComposerAuditCollector())->collect($rootDir);
                $targets = array_merge($targets, $auditCollected['targets']);
                $collectorErrors = array_merge($collectorErrors, $auditCollected['errors']);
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

        if ($config->baseline !== null) {
            $config->baseline = $this->resolveBaselineReadPath($config->baseline, $rootDir, $hasCliBaseline);
        }

        $engine = new ScannerEngine($registry);

        if ($genBaseline !== null) {
            $baselineManager = new BaselineManager();
            $existingFingerprints = $config->baseline !== null
                ? $baselineManager->load($config->baseline)
                : [];

            $unfilteredConfig = clone $config;
            $unfilteredConfig->baseline = null;
            $unfilteredResult = $engine->scan($targets, $unfilteredConfig, $rootDir, $collectorErrors, $reportOnlyPaths);

            $resolvedGenBaseline = $this->resolvePathAgainstRoot($genBaseline, $rootDir);
            $baselineManager->save($resolvedGenBaseline, $unfilteredResult->findings);
            $this->writeStderr(sprintf(
                '<info>Saved baseline with %d finding(s) to %s</info>',
                count($unfilteredResult->findings),
                $resolvedGenBaseline
            ));

            $result = $existingFingerprints !== []
                ? $this->applyBaselineFilter($unfilteredResult, $existingFingerprints)
                : $unfilteredResult;
        } else {
            $result = $engine->scan($targets, $config, $rootDir, $collectorErrors, $reportOnlyPaths);
        }

        $this->emitReport($result, $format, $registry, $this->option('output'), $summaryOnly, $groupBy);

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

    private function collectLaravelRuntime(bool $noPhpRuntime, ?string $targetPhpVersion = null, bool $fromCli = false): ScanTarget
    {
        $target = (new LaravelRuntimeCollector())->collect($this->laravel);
        if ($noPhpRuntime) {
            unset($target->metadata['php']);
        } elseif ($targetPhpVersion !== null) {
            $target->metadata['php'] = [
                'version' => $targetPhpVersion,
                'sapi' => 'external',
                'ini' => [],
                'source' => $fromCli ? 'cli:--php-version' : 'config:target_php_version',
            ];
        }

        return $target;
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

    private function emitLegacyPhpWarningIfNeeded(string $phpVersion): void
    {
        if (preg_match('/^(\d+)\.(\d+)/', trim($phpVersion), $m) !== 1) {
            return;
        }

        $major = (int) $m[1];
        $minor = (int) $m[2];
        if ($major < 8 || ($major === 8 && $minor < 2)) {
            $this->writeStderr(sprintf(
                '<error>WARNING: Legacy PHP %s detected — upgrade to PHP 8.2+ (>= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1).</error>',
                $phpVersion
            ));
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

    private function writeStderr(string $message): void
    {
        $rawOutput = method_exists($this->output, 'getOutput') ? $this->output->getOutput() : $this->output;
        if ($rawOutput instanceof ConsoleOutputInterface) {
            $rawOutput->getErrorOutput()->writeln($message);
        }
    }

    /**
     * @param mixed $outputFile
     */
    private function emitReport(
        ScanResult $result,
        string $format,
        RuleRegistry $registry,
        $outputFile,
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
                $reporter = new CliReporter($this->output->isDecorated(), $summaryOnly, $groupBy);
                break;
            default:
                throw new \InvalidArgumentException(sprintf('Unknown format "%s". Use cli, json, sarif, or html.', $format));
        }

        $rendered = $reporter->render($result);
        if (is_string($outputFile) && $outputFile !== '') {
            $dir = dirname($outputFile);
            if ($dir !== '' && $dir !== '.' && !is_dir($dir)) {
                if (!@mkdir($dir, 0775, true) && !is_dir($dir)) {
                    throw new \RuntimeException(sprintf('Unable to create output directory: %s', $dir));
                }
            }
            if (@file_put_contents($outputFile, $rendered) === false) {
                throw new \RuntimeException(sprintf('Unable to write report to file: %s', $outputFile));
            }
            $this->info(sprintf('Report written to %s (%s)', $outputFile, $format));
        } else {
            $this->output->write($rendered);
        }
    }
}
