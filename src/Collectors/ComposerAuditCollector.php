<?php

declare(strict_types=1);

namespace SentinelAudit\Collectors;

use SentinelAudit\Core\ScanTarget;

/**
 * Opt-in collector that runs `composer audit --format=json` and emits a composer-audit ScanTarget
 * for dependency CVE & abandoned-package rules. Automatically falls back to querying the public
 * Packagist Security Advisories API in pure PHP when Composer is unavailable, older than v2.4,
 * or when only `composer.json` is present (no `composer.lock` or `vendor/composer/installed.json`).
 * Supports injecting custom process runner and Packagist HTTP client callables for offline tests.
 */
final class ComposerAuditCollector
{
    private const DEFAULT_TIMEOUT_SECONDS = 60;
    private const MAX_OUTPUT_BYTES = 16777216;
    private const MAX_LOCK_BYTES = 10485760; // 10 MiB
    private const PACKAGIST_ADVISORIES_URL = 'https://packagist.org/api/security-advisories/';
    private const PACKAGIST_BATCH_SIZE = 100;
    private const MAX_PACKAGIST_PACKAGES = 2000;
    private const MAX_PACKAGIST_BATCHES = 20;
    private const PACKAGIST_MAX_RESPONSE_BYTES = 8388608; // 8 MiB
    private const PACKAGIST_HTTP_TIMEOUT_SECONDS = 20;
    private const COMPOSER_PACKAGE_NAME_REGEX = '/^[a-z0-9](?:[_.-]?[a-z0-9]+)*\/[a-z0-9](?:(?:[._-]|--)?[a-z0-9]+)*$/i';

    /** @var callable|null */
    private $runner;

    private ?string $composerBinary;

    private int $timeoutSeconds;

    /** @var callable|null */
    private $packagistClient;

    public function __construct(
        ?callable $runner = null,
        ?string $composerBinary = null,
        int $timeoutSeconds = self::DEFAULT_TIMEOUT_SECONDS,
        ?callable $packagistClient = null
    ) {
        $this->runner = $runner;
        $this->composerBinary = $composerBinary !== null && trim($composerBinary) !== '' ? trim($composerBinary) : null;
        $this->timeoutSeconds = max(1, $timeoutSeconds);
        $this->packagistClient = $packagistClient;
    }

    /**
     * @return array{targets: list<ScanTarget>, errors: list<string>}
     */
    public function collect(string $rootDir): array
    {
        $realRoot = realpath($rootDir);
        $resolvedRoot = $realRoot !== false ? $realRoot : rtrim($rootDir, "/\\");
        $lockPath = $resolvedRoot . DIRECTORY_SEPARATOR . 'composer.lock';
        $installedPath = $resolvedRoot . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'composer' . DIRECTORY_SEPARATOR . 'installed.json';
        $composerJsonPath = $resolvedRoot . DIRECTORY_SEPARATOR . 'composer.json';

        $realLock = file_exists($lockPath) ? realpath($lockPath) : false;
        if (is_link($lockPath) && ($realLock === false || $realRoot === false || !$this->isPathWithin($realLock, $realRoot))) {
            return [
                'targets' => [],
                'errors' => [
                    'Composer audit skipped: composer.lock symlink points outside the scanned repository root.',
                ],
            ];
        }

        $hasLock = is_file($lockPath) && $realLock !== false && $realRoot !== false && $this->isPathWithin($realLock, $realRoot);

        $realComposerJson = file_exists($composerJsonPath) ? realpath($composerJsonPath) : false;
        if (is_link($composerJsonPath) && ($realComposerJson === false || $realRoot === false || !$this->isPathWithin($realComposerJson, $realRoot))) {
            return [
                'targets' => [],
                'errors' => [
                    'Composer audit skipped: composer.json symlink points outside the scanned repository root.',
                ],
            ];
        }

        $hasComposerJson = is_file($composerJsonPath) && $realComposerJson !== false && $realRoot !== false && $this->isPathWithin($realComposerJson, $realRoot);

        $realInstalled = file_exists($installedPath) ? realpath($installedPath) : false;
        $installedEscapes = is_link($installedPath) && ($realInstalled === false || $realRoot === false || !$this->isPathWithin($realInstalled, $realRoot));
        if (!$hasLock && $installedEscapes) {
            return [
                'targets' => [],
                'errors' => [
                    'Composer audit skipped: vendor/composer/installed.json symlink points outside the scanned repository root.',
                ],
            ];
        }
        $hasInstalled = !$installedEscapes && is_file($installedPath) && $realInstalled !== false && $realRoot !== false && $this->isPathWithin($realInstalled, $realRoot);

        if (!$hasLock && !$hasInstalled && !$hasComposerJson) {
            return [
                'targets' => [],
                'errors' => [
                    sprintf(
                        'Composer audit skipped: neither composer.lock, vendor/composer/installed.json, nor composer.json was found in %s.',
                        $rootDir
                    ),
                ],
            ];
        }

        // Neither composer.lock nor vendor/composer/installed.json exists, but composer.json does:
        // use pure-PHP Packagist Security Advisories API fallback on composer.json constraints.
        if (!$hasLock && !$hasInstalled && $hasComposerJson && is_string($realRoot) && is_string($realComposerJson)) {
            return $this->collectViaPackagistFallback($realRoot, null, null, $realComposerJson);
        }

        $composerCmd = $this->resolveComposerCommand($resolvedRoot);
        if ($composerCmd === null) {
            if ($this->runner !== null) {
                $composerCmd = ['composer'];
            } elseif (is_string($realRoot)) {
                return $this->collectViaPackagistFallback(
                    $realRoot,
                    $hasLock && is_string($realLock) ? $realLock : null,
                    $hasInstalled && is_string($realInstalled) ? $realInstalled : null,
                    $hasComposerJson && is_string($realComposerJson) ? $realComposerJson : null
                );
            } else {
                return [
                    'targets' => [],
                    'errors' => [
                        'Composer audit skipped: could not locate a trusted "composer" executable on PATH.',
                    ],
                ];
            }
        }

        $args = array_merge($composerCmd, [
            'audit',
            '--no-plugins',
            '--no-scripts',
            '--format=json',
            '--no-interaction',
            '--no-ansi',
            '--working-dir=' . $resolvedRoot,
        ]);

        if ($hasLock) {
            $args[] = '--locked';
        }

        // Never pass the untrusted repository directory as proc_open()'s working directory (prevents
        // Windows CWD DLL/executable hijack); rely exclusively on --working-dir=$resolvedRoot.
        $safeWorkingDir = $this->resolveSafeWorkingDir($resolvedRoot);
        $result = $this->runCommand($args, $safeWorkingDir);

        // Composer audit exit codes:
        //   0 = no advisories or abandoned packages
        //   1 = security advisories found (valid JSON on stdout)
        //   2 = abandoned packages found (valid JSON on stdout)
        //   3 = both advisories and abandoned packages found (valid JSON on stdout)
        $exitCode = $result['exitCode'];
        $stdout = trim($result['stdout']);
        $stderr = trim($result['stderr']);

        // Composer v1 / < 2.4 rejects `audit` (often with exit code 1 or 255) or `--locked`.
        // Automatically fall back to the pure-PHP Packagist Security Advisories API.
        $looksLikeJsonPayload = $stdout !== '' && str_starts_with($stdout, '{');
        if (
            (!in_array($exitCode, [0, 1, 2, 3], true) || !$looksLikeJsonPayload)
            && $this->isComposerAuditUnsupported($exitCode, $stderr, $stdout)
            && is_string($realRoot)
        ) {
            return $this->collectViaPackagistFallback(
                $realRoot,
                $hasLock && is_string($realLock) ? $realLock : null,
                $hasInstalled && is_string($realInstalled) ? $realInstalled : null,
                $hasComposerJson && is_string($realComposerJson) ? $realComposerJson : null
            );
        }

        if (!in_array($exitCode, [0, 1, 2, 3], true)) {
            $detail = $stderr !== '' ? $stderr : ($stdout !== '' ? $stdout : sprintf('exit code %d', $exitCode));
            if (strlen($detail) > 300) {
                $detail = substr($detail, 0, 297) . '...';
            }

            return [
                'targets' => [],
                'errors' => [
                    sprintf('Composer audit failed (exit %d): %s', $exitCode, $detail),
                ],
            ];
        }

        if ($stdout === '') {
            return [
                'targets' => [],
                'errors' => [
                    sprintf(
                        'Composer audit returned empty output%s.',
                        $stderr !== '' ? ': ' . substr($stderr, 0, 200) : ''
                    ),
                ],
            ];
        }

        try {
            $decoded = json_decode($stdout, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            return [
                'targets' => [],
                'errors' => [
                    sprintf('Composer audit returned invalid JSON: %s', $e->getMessage()),
                ],
            ];
        }

        if (!is_array($decoded)) {
            return [
                'targets' => [],
                'errors' => [
                    'Composer audit returned an unexpected JSON payload (expected object).',
                ],
            ];
        }

        $lockRelativePath = $hasLock ? 'composer.lock' : 'vendor/composer/installed.json';
        $sourceRealPath = $hasLock ? $realLock : $realInstalled;
        $lockContent = '';
        if (is_string($sourceRealPath) && is_string($realRoot)) {
            $loaded = $this->readBoundedFile($sourceRealPath, $realRoot);
            if ($loaded['content'] !== null) {
                $lockContent = $loaded['content'];
            }
        }

        return [
            'targets' => [
                ScanTarget::composerAudit($lockRelativePath, $decoded, $lockContent),
            ],
            'errors' => [],
        ];
    }

    /**
     * Evaluates whether a concrete installed/locked package version satisfies a Packagist
     * `affectedVersions` expression (e.g. `>=5.0,<6.5.0|>=7.0,<7.4.5`).
     */
    public static function isVersionAffected(string $version, string $affectedVersions): bool
    {
        $normalized = self::normalizeCanonicalVersion($version, false, false);
        if ($normalized === null) {
            return false;
        }

        $affectedIntervals = self::parseVersionIntervals($affectedVersions, true);
        if ($affectedIntervals === []) {
            return false;
        }

        return self::isVersionInIntervals($normalized, $affectedIntervals);
    }

    /**
     * Evaluates whether a `composer.json` constraint (exact pin or upper-bounded range)
     * is affected by a Packagist `affectedVersions` expression with zero false positives on
     * ranges that permit patched versions (e.g. `^6.0` when fixed in `6.5.0`).
     */
    public static function isConstraintAffected(string $constraint, string $affectedVersions): bool
    {
        $constraintIntervals = self::parseVersionIntervals($constraint, false, true);
        if ($constraintIntervals === []) {
            return false;
        }

        $affectedIntervals = self::mergeIntervals(self::parseVersionIntervals($affectedVersions, true, false));
        if ($affectedIntervals === []) {
            return false;
        }

        // Every OR branch permitted by composer.json must be guaranteed affected
        // (an exact pin in affectedVersions, or an upper-bounded range completely covered).
        foreach ($constraintIntervals as $branch) {
            if ($branch['upper'] === null) {
                return false;
            }

            if (self::isExactPointInterval($branch)) {
                if ($branch['lower'] === null || !self::isVersionInIntervals($branch['lower'], $affectedIntervals)) {
                    return false;
                }
                continue;
            }

            if (!self::isRangeCoveredByIntervals($branch, $affectedIntervals)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Pure-PHP Packagist Security Advisories API fallback.
     * Priority: composer.lock -> vendor/composer/installed.json -> composer.json.
     *
     * @return array{targets: list<ScanTarget>, errors: list<string>}
     */
    private function collectViaPackagistFallback(
        string $realRoot,
        ?string $realLock,
        ?string $realInstalled,
        ?string $realComposerJson
    ): array {
        $relativeSourcePath = '';
        $sourceKind = '';
        $sourceRealPath = '';
        $isConstraintSource = false;

        if ($realLock !== null) {
            $relativeSourcePath = 'composer.lock';
            $sourceKind = 'composer.lock';
            $sourceRealPath = $realLock;
        } elseif ($realInstalled !== null) {
            $relativeSourcePath = 'vendor/composer/installed.json';
            $sourceKind = 'vendor/composer/installed.json';
            $sourceRealPath = $realInstalled;
        } elseif ($realComposerJson !== null) {
            $relativeSourcePath = 'composer.json';
            $sourceKind = 'composer.json';
            $sourceRealPath = $realComposerJson;
            $isConstraintSource = true;
        } else {
            return [
                'targets' => [],
                'errors' => [
                    'Packagist security advisories fallback skipped: no readable Composer manifest found.',
                ],
            ];
        }

        $loaded = $this->readBoundedFile($sourceRealPath, $realRoot);
        if ($loaded['content'] === null) {
            return [
                'targets' => [],
                'errors' => [
                    sprintf(
                        'Packagist security advisories fallback failed reading %s: %s',
                        $relativeSourcePath,
                        $loaded['error'] ?? 'unable to read file'
                    ),
                ],
            ];
        }

        $sourceContent = $loaded['content'];

        try {
            $decoded = json_decode($sourceContent, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            return [
                'targets' => [],
                'errors' => [
                    sprintf('Packagist security advisories fallback failed parsing %s: %s', $relativeSourcePath, $e->getMessage()),
                ],
            ];
        }

        if (!is_array($decoded)) {
            return [
                'targets' => [],
                'errors' => [
                    sprintf('Packagist security advisories fallback failed: %s did not contain a JSON object/array.', $relativeSourcePath),
                ],
            ];
        }

        $extractedPackages = $this->extractPackagesFromManifest($decoded, $sourceKind);
        if ($extractedPackages === []) {
            return [
                'targets' => [
                    ScanTarget::composerAudit(
                        $relativeSourcePath,
                        [
                            'advisories' => [],
                            'abandoned' => [],
                            '_source' => $sourceKind,
                        ],
                        $sourceContent
                    ),
                ],
                'errors' => [],
            ];
        }

        $warnings = [];
        $totalExtracted = count($extractedPackages);
        if ($totalExtracted > self::MAX_PACKAGIST_PACKAGES) {
            $skippedPackages = $totalExtracted - self::MAX_PACKAGIST_PACKAGES;
            $extractedPackages = array_slice($extractedPackages, 0, self::MAX_PACKAGIST_PACKAGES);
            $warnings[] = sprintf(
                'Packagist security advisories fallback capped at %d packages (%d additional package(s) skipped).',
                self::MAX_PACKAGIST_PACKAGES,
                $skippedPackages
            );
        }

        $packageNames = [];
        foreach ($extractedPackages as $entry) {
            if (self::isValidComposerPackageName($entry['name'])) {
                $packageNames[] = $entry['name'];
            }
        }

        if ($packageNames === []) {
            return [
                'targets' => [
                    ScanTarget::composerAudit(
                        $relativeSourcePath,
                        [
                            'advisories' => [],
                            'abandoned' => [],
                            '_source' => $sourceKind,
                        ],
                        $sourceContent
                    ),
                ],
                'errors' => $warnings,
            ];
        }

        $advisoriesByLowerPkg = [];
        $batches = array_chunk($packageNames, self::PACKAGIST_BATCH_SIZE);
        if (count($batches) > self::MAX_PACKAGIST_BATCHES) {
            $batches = array_slice($batches, 0, self::MAX_PACKAGIST_BATCHES);
            $warnings[] = sprintf(
                'Packagist security advisories fallback capped at %d request batches.',
                self::MAX_PACKAGIST_BATCHES
            );
        }

        $deadline = microtime(true) + $this->timeoutSeconds;
        $batchesCompleted = 0;
        $totalBatches = count($batches);
        foreach ($batches as $batch) {
            $remainingSeconds = $deadline - microtime(true);
            if ($batchesCompleted > 0 && $remainingSeconds <= 0.0) {
                return [
                    'targets' => [],
                    'errors' => [
                        sprintf(
                            'Packagist security advisories fallback timed out after %d second(s) (%d/%d batches completed).',
                            $this->timeoutSeconds,
                            $batchesCompleted,
                            $totalBatches
                        ),
                    ],
                ];
            }

            $batchTimeout = max(1, min((int) ceil($remainingSeconds), self::PACKAGIST_HTTP_TIMEOUT_SECONDS));
            $batchResult = $this->queryPackagistAdvisoriesBatch($batch, $batchTimeout);
            if ($batchResult['error'] !== null) {
                return [
                    'targets' => [],
                    'errors' => [
                        sprintf('Packagist security advisories fallback failed: %s', $batchResult['error']),
                    ],
                ];
            }
            $batchesCompleted++;

            foreach ($batchResult['advisories'] as $pkgKey => $entries) {
                if (!is_string($pkgKey) || !is_array($entries)) {
                    continue;
                }
                $lowerKey = strtolower(trim($pkgKey));
                if ($lowerKey === '') {
                    continue;
                }
                if (!isset($advisoriesByLowerPkg[$lowerKey])) {
                    $advisoriesByLowerPkg[$lowerKey] = [];
                }
                foreach ($entries as $adv) {
                    if (is_array($adv)) {
                        $advisoriesByLowerPkg[$lowerKey][] = $adv;
                    }
                }
            }
        }

        $matchedAdvisories = [];
        foreach ($extractedPackages as $entry) {
            $pkgName = $entry['name'];
            $lowerPkg = strtolower($pkgName);
            $spec = $entry['spec'];
            $candidates = $advisoriesByLowerPkg[$lowerPkg] ?? [];
            if ($candidates === []) {
                continue;
            }

            foreach ($candidates as $advisory) {
                $affected = isset($advisory['affectedVersions']) && is_string($advisory['affectedVersions'])
                    ? trim($advisory['affectedVersions'])
                    : '';
                if ($affected === '') {
                    continue;
                }

                $isAffected = $isConstraintSource
                    ? self::isConstraintAffected($spec, $affected)
                    : self::isVersionAffected($spec, $affected);

                if (!$isAffected) {
                    continue;
                }

                $enriched = $advisory;
                if (!isset($enriched['packageName']) || !is_string($enriched['packageName']) || trim($enriched['packageName']) === '') {
                    $enriched['packageName'] = $pkgName;
                }
                $enriched['_sentinel_source'] = $sourceKind;
                $enriched['_sentinel_constraint'] = $isConstraintSource ? $spec : null;
                $enriched['_sentinel_installed'] = $isConstraintSource ? null : $spec;

                if (!isset($matchedAdvisories[$pkgName])) {
                    $matchedAdvisories[$pkgName] = [];
                }
                $matchedAdvisories[$pkgName][] = $enriched;
            }
        }

        return [
            'targets' => [
                ScanTarget::composerAudit(
                    $relativeSourcePath,
                    [
                        'advisories' => $matchedAdvisories,
                        'abandoned' => [],
                        '_source' => $sourceKind,
                    ],
                    $sourceContent
                ),
            ],
            'errors' => $warnings,
        ];
    }

    /**
     * Extracts package names and versions/constraints from composer.lock,
     * vendor/composer/installed.json (Composer v1 list or v2 {"packages": [...]}),
     * or composer.json (require + require-dev).
     *
     * @param array<mixed> $decoded
     * @return list<array{name: string, spec: string}>
     */
    private function extractPackagesFromManifest(array $decoded, string $sourceKind): array
    {
        $packages = [];
        $seen = [];

        if ($sourceKind === 'composer.lock') {
            foreach (['packages', 'packages-dev'] as $section) {
                if (!isset($decoded[$section]) || !is_array($decoded[$section])) {
                    continue;
                }
                foreach ($decoded[$section] as $pkg) {
                    if (!is_array($pkg)) {
                        continue;
                    }
                    $name = isset($pkg['name']) && is_string($pkg['name']) ? trim($pkg['name']) : '';
                    $version = isset($pkg['version']) && is_string($pkg['version']) ? trim($pkg['version']) : '';
                    if (!self::isValidComposerPackageName($name) || $version === '') {
                        continue;
                    }
                    $lower = strtolower($name);
                    if (isset($seen[$lower])) {
                        continue;
                    }
                    $seen[$lower] = true;
                    $packages[] = ['name' => $name, 'spec' => $version];
                }
            }

            return $packages;
        }

        if ($sourceKind === 'vendor/composer/installed.json') {
            // Support both Composer v2 ({"packages": [...]}) and Composer v1 ([{...}, ...])
            $list = isset($decoded['packages']) && is_array($decoded['packages'])
                ? $decoded['packages']
                : $decoded;

            foreach ($list as $pkg) {
                if (!is_array($pkg)) {
                    continue;
                }
                $name = isset($pkg['name']) && is_string($pkg['name']) ? trim($pkg['name']) : '';
                $version = isset($pkg['version']) && is_string($pkg['version']) ? trim($pkg['version']) : '';
                if ($version === '' && isset($pkg['version_normalized']) && is_string($pkg['version_normalized'])) {
                    $version = trim($pkg['version_normalized']);
                }
                if (!self::isValidComposerPackageName($name) || $version === '') {
                    continue;
                }
                $lower = strtolower($name);
                if (isset($seen[$lower])) {
                    continue;
                }
                $seen[$lower] = true;
                $packages[] = ['name' => $name, 'spec' => $version];
            }

            return $packages;
        }

        if ($sourceKind === 'composer.json') {
            foreach (['require', 'require-dev'] as $section) {
                if (!isset($decoded[$section]) || !is_array($decoded[$section])) {
                    continue;
                }
                foreach ($decoded[$section] as $pkgName => $constraint) {
                    if (!is_string($pkgName) || !is_string($constraint)) {
                        continue;
                    }
                    $name = trim($pkgName);
                    $spec = trim($constraint);
                    // Skip platform entries (`php`, `ext-*`, `lib-*`, `composer-*-api`) and invalid package names
                    if (!self::isValidComposerPackageName($name) || $spec === '') {
                        continue;
                    }
                    $lower = strtolower($name);
                    if (isset($seen[$lower])) {
                        continue;
                    }
                    $seen[$lower] = true;
                    $packages[] = ['name' => $name, 'spec' => $spec];
                }
            }
        }

        return $packages;
    }

    private static function isValidComposerPackageName(string $name): bool
    {
        if ($name === '' || strlen($name) > 255) {
            return false;
        }

        return preg_match(self::COMPOSER_PACKAGE_NAME_REGEX, $name) === 1;
    }

    /**
     * Queries Packagist's public Security Advisories API for a batch of package names.
     *
     * @param list<string> $batch
     * @return array{advisories: array<string, mixed>, error: ?string}
     */
    private function queryPackagistAdvisoriesBatch(array $batch, ?int $httpTimeout = null): array
    {
        $validBatch = [];
        $parts = [];
        foreach ($batch as $pkgName) {
            if (!self::isValidComposerPackageName($pkgName)) {
                continue;
            }
            $validBatch[] = $pkgName;
            $parts[] = 'packages[]=' . rawurlencode($pkgName);
        }
        if ($validBatch === []) {
            return ['advisories' => [], 'error' => null];
        }
        $formBody = implode('&', $parts);

        $response = $this->postToPackagist($formBody, $validBatch, $httpTimeout);
        if ($response['error'] !== null) {
            return ['advisories' => [], 'error' => $response['error']];
        }

        if ($response['status'] < 200 || $response['status'] >= 300) {
            return [
                'advisories' => [],
                'error' => sprintf('Packagist API returned HTTP status %d.', $response['status']),
            ];
        }

        try {
            $decoded = json_decode($response['body'], true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            return [
                'advisories' => [],
                'error' => sprintf('Packagist API returned invalid JSON: %s', $e->getMessage()),
            ];
        }

        if (!is_array($decoded)) {
            return [
                'advisories' => [],
                'error' => 'Packagist API returned unexpected JSON payload (expected object).',
            ];
        }

        $advisories = isset($decoded['advisories']) && is_array($decoded['advisories'])
            ? $decoded['advisories']
            : [];

        return ['advisories' => $advisories, 'error' => null];
    }

    /**
     * Sends a POST request to Packagist's Security Advisories API with strict TLS verification,
     * bounded timeout, and response size cap. Uses injectable `$packagistClient` when provided.
     *
     * @param list<string> $batch
     * @return array{status: int, body: string, error: ?string}
     */
    private function postToPackagist(string $formBody, array $batch, ?int $httpTimeout = null): array
    {
        if ($this->packagistClient !== null) {
            $custom = ($this->packagistClient)(self::PACKAGIST_ADVISORIES_URL, $formBody, $batch);
            if (is_string($custom)) {
                return ['status' => 200, 'body' => $custom, 'error' => null];
            }
            if (is_array($custom)) {
                return [
                    'status' => (int) ($custom['status'] ?? 200),
                    'body' => (string) ($custom['body'] ?? ''),
                    'error' => isset($custom['error']) && is_string($custom['error']) && $custom['error'] !== ''
                        ? $custom['error']
                        : null,
                ];
            }

            return ['status' => 0, 'body' => '', 'error' => 'Custom Packagist HTTP client returned an invalid response.'];
        }

        $resolvedTimeout = $httpTimeout !== null
            ? max(1, min($httpTimeout, self::PACKAGIST_HTTP_TIMEOUT_SECONDS))
            : min($this->timeoutSeconds, self::PACKAGIST_HTTP_TIMEOUT_SECONDS);

        if (function_exists('curl_init')) {
            return $this->postToPackagistWithCurl($formBody, $resolvedTimeout);
        }

        return $this->postToPackagistWithStreams($formBody, $resolvedTimeout);
    }

    /**
     * @return array{status: int, body: string, error: ?string}
     */
    private function postToPackagistWithCurl(string $formBody, int $httpTimeout): array
    {
        $ch = curl_init(self::PACKAGIST_ADVISORIES_URL);
        if ($ch === false) {
            return ['status' => 0, 'body' => '', 'error' => 'Failed to initialize cURL for Packagist API request.'];
        }

        $body = '';
        $exceededCap = false;
        $maxBytes = self::PACKAGIST_MAX_RESPONSE_BYTES;

        $options = [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $formBody,
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_TIMEOUT => $httpTimeout,
            CURLOPT_CONNECTTIMEOUT => min(10, $httpTimeout),
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_ENCODING => '',
            CURLOPT_USERAGENT => 'SentinelAudit/1.3 (+security-scanner)',
            CURLOPT_HTTPHEADER => [
                'Content-Type: application/x-www-form-urlencoded',
                'Accept: application/json',
            ],
            CURLOPT_WRITEFUNCTION => static function ($curl, string $chunk) use (&$body, &$exceededCap, $maxBytes): int {
                $chunkLen = strlen($chunk);
                if (strlen($body) + $chunkLen > $maxBytes) {
                    $exceededCap = true;

                    return 0;
                }
                $body .= $chunk;

                return $chunkLen;
            },
        ];

        if (defined('CURLOPT_PROTOCOLS') && defined('CURLPROTO_HTTPS')) {
            $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTPS;
        }
        if (defined('CURLOPT_REDIR_PROTOCOLS') && defined('CURLPROTO_HTTPS')) {
            $options[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTPS;
        }

        curl_setopt_array($ch, $options);
        $ok = curl_exec($ch);
        $errno = curl_errno($ch);
        $errMsg = curl_error($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);

        if (PHP_VERSION_ID < 80000) {
            curl_close($ch);
        }

        if ($exceededCap) {
            return [
                'status' => 0,
                'body' => '',
                'error' => sprintf('Packagist API response exceeded %d byte safety cap.', $maxBytes),
            ];
        }

        if ($ok === false) {
            return [
                'status' => 0,
                'body' => '',
                'error' => $errMsg !== '' ? $errMsg : sprintf('cURL error %d', $errno),
            ];
        }

        return ['status' => $status, 'body' => $body, 'error' => null];
    }

    /**
     * @return array{status: int, body: string, error: ?string}
     */
    private function postToPackagistWithStreams(string $formBody, int $httpTimeout): array
    {
        $context = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => implode("\r\n", [
                    'Content-Type: application/x-www-form-urlencoded',
                    'Accept: application/json',
                    'User-Agent: SentinelAudit/1.3 (+security-scanner)',
                ]),
                'content' => $formBody,
                'timeout' => $httpTimeout,
                'ignore_errors' => true,
                'follow_location' => 0,
                'max_redirects' => 0,
            ],
            'ssl' => [
                'verify_peer' => true,
                'verify_peer_name' => true,
            ],
        ]);

        $fp = @fopen(self::PACKAGIST_ADVISORIES_URL, 'rb', false, $context);
        if ($fp === false) {
            return ['status' => 0, 'body' => '', 'error' => 'Failed to connect to Packagist API via HTTPS stream wrapper.'];
        }

        try {
            $meta = stream_get_meta_data($fp);
            $rawHeaders = isset($meta['wrapper_data']) && is_array($meta['wrapper_data']) ? $meta['wrapper_data'] : [];
            $body = stream_get_contents($fp, self::PACKAGIST_MAX_RESPONSE_BYTES + 1);
        } finally {
            fclose($fp);
        }

        if (!is_string($body)) {
            return ['status' => 0, 'body' => '', 'error' => 'Failed to read Packagist API response stream.'];
        }

        if (strlen($body) > self::PACKAGIST_MAX_RESPONSE_BYTES) {
            return [
                'status' => 0,
                'body' => '',
                'error' => sprintf('Packagist API response exceeded %d byte safety cap.', self::PACKAGIST_MAX_RESPONSE_BYTES),
            ];
        }

        $status = 0;
        foreach ($rawHeaders as $line) {
            if (is_string($line) && preg_match('/^HTTP\/\S+\s+(\d{3})/i', trim($line), $m) === 1) {
                $status = (int) $m[1];
            }
        }

        return ['status' => $status, 'body' => $body, 'error' => null];
    }

    /**
     * Detects Composer v1 / < 2.4 failures where `composer audit` or `--locked` is unsupported.
     */
    private function isComposerAuditUnsupported(int $exitCode, string $stderr, string $stdout): bool
    {
        if ($exitCode === 127) {
            return true;
        }

        $combined = strtolower($stderr . "\n" . $stdout);

        return str_contains($combined, 'command "audit" is not defined')
            || str_contains($combined, "command 'audit' is not defined")
            || (str_contains($combined, 'audit') && str_contains($combined, 'is not defined'))
            || str_contains($combined, 'the "--locked" option does not exist')
            || (str_contains($combined, '--locked') && str_contains($combined, 'does not exist'));
    }

    /**
     * Safely reads a repository file after verifying symlink containment and size caps.
     *
     * @return array{content: ?string, error: ?string}
     */
    private function readBoundedFile(string $realPath, string $realRoot): array
    {
        if (!$this->isPathWithin($realPath, $realRoot)) {
            return ['content' => null, 'error' => 'path escapes the scanned repository root'];
        }

        $size = @filesize($realPath);
        if ($size === false) {
            return ['content' => null, 'error' => 'failed to determine file size'];
        }
        if ($size > self::MAX_LOCK_BYTES) {
            return [
                'content' => null,
                'error' => sprintf('file exceeds %d byte size cap', self::MAX_LOCK_BYTES),
            ];
        }

        $raw = @file_get_contents($realPath, false, null, 0, self::MAX_LOCK_BYTES);
        if (!is_string($raw)) {
            return ['content' => null, 'error' => 'failed to read file contents'];
        }

        return ['content' => $raw, 'error' => null];
    }

    /**
     * Parses a Composer / Packagist version constraint expression (OR via `|`/`||`,
     * AND via `,` or whitespace) into normalized version intervals.
     *
     * @return list<array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool}>
     */
    private static function parseVersionIntervals(string $expression, bool $allowDevSuffix, bool $strictAllBranches = false): array
    {
        $trimmed = trim($expression);
        if ($trimmed === '') {
            return [];
        }

        $orBranches = preg_split('/\s*\|\|?\s*/', $trimmed);
        if (!is_array($orBranches)) {
            return [];
        }

        $intervals = [];
        foreach ($orBranches as $branch) {
            $branch = trim($branch);
            if ($branch === '') {
                continue;
            }
            // Skip inline alias constraints (`dev-main as 1.0`)
            if (preg_match('/\bas\b/i', $branch) === 1) {
                if ($strictAllBranches) {
                    return [];
                }
                continue;
            }

            $parsed = self::parseAndBranch($branch, $allowDevSuffix);
            if ($parsed === null || $parsed === []) {
                if ($strictAllBranches) {
                    return [];
                }
                continue;
            }

            foreach ($parsed as $interval) {
                $intervals[] = $interval;
            }
        }

        return $intervals;
    }

    /**
     * @return list<array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool}>|null
     */
    private static function parseAndBranch(string $branch, bool $allowDevSuffix): ?array
    {
        // Strip trailing stability flags like `@stable`, `@beta`, `@RC`
        $cleaned = (string) preg_replace('/@(?:stable|rc|beta|alpha|dev)\b/i', '', $branch);
        $cleaned = trim($cleaned);
        if ($cleaned === '') {
            return null;
        }

        // Normalize spaces immediately after comparator/range operators (`>= 5.0` -> `>=5.0`)
        $cleaned = (string) preg_replace('/(>=|<=|==|!=|>|<|=|\^|~)\s+/', '$1', $cleaned);

        // Support hyphen ranges: `1.0 - 2.0` -> `>=1.0` AND `<=2.0` / `<2.1.0-dev`
        if (preg_match('/^([^\s,]+)\s+-\s+([^\s,]+)$/', $cleaned, $hm) === 1) {
            $low = self::normalizeCanonicalVersion($hm[1], true, $allowDevSuffix);
            if ($low === null) {
                return null;
            }
            $highBound = self::hyphenUpperBound($hm[2], $allowDevSuffix);
            if ($highBound === null) {
                return null;
            }

            $intersected = self::intersectIntervals(
                ['lower' => $low, 'lowerInclusive' => true, 'upper' => null, 'upperInclusive' => false],
                $highBound
            );

            return $intersected !== null ? [$intersected] : [];
        }

        $tokens = preg_split('/[\s,]+/', $cleaned);
        if (!is_array($tokens) || $tokens === []) {
            return null;
        }

        $currentIntervals = [[
            'lower' => null,
            'lowerInclusive' => false,
            'upper' => null,
            'upperInclusive' => false,
        ]];

        foreach ($tokens as $tok) {
            $tok = trim($tok);
            if ($tok === '') {
                continue;
            }

            $tokIntervals = self::parseSingleConstraintToken($tok, $allowDevSuffix);
            if ($tokIntervals === null) {
                return null;
            }

            $nextIntervals = [];
            foreach ($currentIntervals as $currIv) {
                foreach ($tokIntervals as $tokIv) {
                    $intersected = self::intersectIntervals($currIv, $tokIv);
                    if ($intersected !== null) {
                        $nextIntervals[] = $intersected;
                        if (count($nextIntervals) > 64) {
                            return null;
                        }
                    }
                }
            }

            if ($nextIntervals === []) {
                return [];
            }

            $currentIntervals = $nextIntervals;
        }

        return $currentIntervals;
    }

    /**
     * @return list<array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool}>|null
     */
    private static function parseSingleConstraintToken(string $token, bool $allowDevSuffix): ?array
    {
        if ($token === '*' || strtolower($token) === 'x' || $token === '*.*' || $token === '*.*.*') {
            return [['lower' => null, 'lowerInclusive' => false, 'upper' => null, 'upperInclusive' => false]];
        }

        // Explicit comparators: >=, <=, ==, !=, >, <, =
        if (preg_match('/^(>=|<=|==|!=|>|<|=)(.+)$/', $token, $m) === 1) {
            $op = $m[1];
            $rawVer = trim($m[2]);

            // Handle comparator with wildcard segment (e.g. `<5.2.*`, `!=5.2.*`)
            if (self::isWildcardVersionToken($rawVer)) {
                $wild = self::parseWildcardToken($rawVer);
                if ($wild === null) {
                    return null;
                }
                if ($op === '=' || $op === '==') {
                    return [$wild];
                }
                if ($op === '!=') {
                    $complement = [];
                    if ($wild['lower'] !== null) {
                        $complement[] = [
                            'lower' => null,
                            'lowerInclusive' => false,
                            'upper' => $wild['lower'],
                            'upperInclusive' => !$wild['lowerInclusive'],
                        ];
                    }
                    if ($wild['upper'] !== null) {
                        $complement[] = [
                            'lower' => $wild['upper'],
                            'lowerInclusive' => !$wild['upperInclusive'],
                            'upper' => null,
                            'upperInclusive' => false,
                        ];
                    }

                    return $complement;
                }
                if ($op === '>=') {
                    return [['lower' => $wild['lower'], 'lowerInclusive' => true, 'upper' => null, 'upperInclusive' => false]];
                }
                if ($op === '<') {
                    return [['lower' => null, 'lowerInclusive' => false, 'upper' => $wild['lower'], 'upperInclusive' => false]];
                }
                if ($op === '<=') {
                    return [['lower' => null, 'lowerInclusive' => false, 'upper' => $wild['upper'], 'upperInclusive' => false]];
                }
                if ($op === '>') {
                    return [['lower' => $wild['upper'], 'lowerInclusive' => true, 'upper' => null, 'upperInclusive' => false]];
                }
            }

            $ver = self::normalizeCanonicalVersion($rawVer, true, $allowDevSuffix);
            if ($ver === null) {
                return null;
            }

            switch ($op) {
                case '>=':
                    return [['lower' => $ver, 'lowerInclusive' => true, 'upper' => null, 'upperInclusive' => false]];
                case '>':
                    return [['lower' => $ver, 'lowerInclusive' => false, 'upper' => null, 'upperInclusive' => false]];
                case '<=':
                    return [['lower' => null, 'lowerInclusive' => false, 'upper' => $ver, 'upperInclusive' => true]];
                case '<':
                    return [['lower' => null, 'lowerInclusive' => false, 'upper' => $ver, 'upperInclusive' => false]];
                case '=':
                case '==':
                    return [['lower' => $ver, 'lowerInclusive' => true, 'upper' => $ver, 'upperInclusive' => true]];
                case '!=':
                    return [
                        ['lower' => null, 'lowerInclusive' => false, 'upper' => $ver, 'upperInclusive' => false],
                        ['lower' => $ver, 'lowerInclusive' => false, 'upper' => null, 'upperInclusive' => false],
                    ];
            }
        }

        // Caret range: `^5.2`, `^0.3`, `^0.0.3`, `^5`
        if (str_starts_with($token, '^')) {
            $caret = self::parseCaretToken(substr($token, 1), $allowDevSuffix);

            return $caret !== null ? [$caret] : null;
        }

        // Tilde range: `~5.2`, `~5.2.0`, `~5`
        if (str_starts_with($token, '~')) {
            $tilde = self::parseTildeToken(substr($token, 1), $allowDevSuffix);

            return $tilde !== null ? [$tilde] : null;
        }

        // Wildcard range: `5.*`, `5.2.*`, `5.2.x` (only in numeric version segments, never in prerelease suffixes like `1.2.3-fix1`)
        if (self::isWildcardVersionToken($token)) {
            $wild = self::parseWildcardToken($token);

            return $wild !== null ? [$wild] : null;
        }

        // Exact version pin: `5.2.17`, `v5.2.17`, `5.2`, `1.2.3-fix1`
        $exact = self::normalizeCanonicalVersion($token, true, $allowDevSuffix);
        if ($exact === null) {
            return null;
        }

        return [['lower' => $exact, 'lowerInclusive' => true, 'upper' => $exact, 'upperInclusive' => true]];
    }

    private static function isWildcardVersionToken(string $token): bool
    {
        $clean = ltrim(trim($token), 'vV');
        if ($clean === '' || str_contains($clean, '-') || str_contains($clean, '+')) {
            return false;
        }

        return preg_match('/(?:^|\.)[xX*](?:$|\.)/', $clean) === 1;
    }

    /**
     * @return array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool}|null
     */
    private static function parseCaretToken(string $rawVer, bool $allowDevSuffix): ?array
    {
        $clean = ltrim(trim($rawVer), 'vV');
        if (preg_match('/^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?/', $clean, $m) !== 1) {
            return null;
        }

        $lower = self::normalizeCanonicalVersion($clean, true, $allowDevSuffix);
        if ($lower === null) {
            return null;
        }

        $major = (int) $m[1];
        $hasMinor = isset($m[2]) && $m[2] !== '';
        $minor = $hasMinor ? (int) $m[2] : 0;
        $hasPatch = isset($m[3]) && $m[3] !== '';
        $patch = $hasPatch ? (int) $m[3] : 0;

        if ($major > 0 || !$hasMinor) {
            $upper = sprintf('%d.0.0.0-dev', $major + 1);
        } elseif ($minor > 0 || !$hasPatch) {
            $upper = sprintf('0.%d.0.0-dev', $minor + 1);
        } else {
            $upper = sprintf('0.0.%d.0-dev', $patch + 1);
        }

        return [
            'lower' => $lower,
            'lowerInclusive' => true,
            'upper' => $upper,
            'upperInclusive' => false,
        ];
    }

    /**
     * @return array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool}|null
     */
    private static function parseTildeToken(string $rawVer, bool $allowDevSuffix): ?array
    {
        $clean = ltrim(trim($rawVer), 'vV');
        if (preg_match('/^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?/', $clean, $m) !== 1) {
            return null;
        }

        $lower = self::normalizeCanonicalVersion($clean, true, $allowDevSuffix);
        if ($lower === null) {
            return null;
        }

        $major = (int) $m[1];
        $hasMinor = isset($m[2]) && $m[2] !== '';
        $minor = $hasMinor ? (int) $m[2] : 0;
        $hasPatch = isset($m[3]) && $m[3] !== '';
        $patch = $hasPatch ? (int) $m[3] : 0;
        $hasBuild = isset($m[4]) && $m[4] !== '';

        // Composer tilde semantics:
        // ~1 -> >=1.0 <2.0-dev; ~1.2 -> >=1.2 <2.0-dev; ~1.2.3 -> >=1.2.3 <1.3.0-dev; ~1.2.3.4 -> >=1.2.3.4 <1.2.4.0-dev
        if ($hasBuild) {
            $upper = sprintf('%d.%d.%d.0-dev', $major, $minor, $patch + 1);
        } elseif ($hasPatch) {
            $upper = sprintf('%d.%d.0.0-dev', $major, $minor + 1);
        } else {
            $upper = sprintf('%d.0.0.0-dev', $major + 1);
        }

        return [
            'lower' => $lower,
            'lowerInclusive' => true,
            'upper' => $upper,
            'upperInclusive' => false,
        ];
    }

    /**
     * @return array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool}|null
     */
    private static function parseWildcardToken(string $rawToken): ?array
    {
        $clean = ltrim(trim($rawToken), 'vV');
        $parts = explode('.', $clean);
        $fixed = [];
        foreach ($parts as $part) {
            $lp = strtolower($part);
            if ($lp === '*' || $lp === 'x') {
                break;
            }
            if (!ctype_digit($part)) {
                return null;
            }
            $fixed[] = (int) $part;
        }

        if ($fixed === []) {
            return ['lower' => null, 'lowerInclusive' => false, 'upper' => null, 'upperInclusive' => false];
        }

        $count = count($fixed);
        if ($count === 1) {
            return [
                'lower' => sprintf('%d.0.0.0', $fixed[0]),
                'lowerInclusive' => true,
                'upper' => sprintf('%d.0.0.0-dev', $fixed[0] + 1),
                'upperInclusive' => false,
            ];
        }
        if ($count === 2) {
            return [
                'lower' => sprintf('%d.%d.0.0', $fixed[0], $fixed[1]),
                'lowerInclusive' => true,
                'upper' => sprintf('%d.%d.0.0-dev', $fixed[0], $fixed[1] + 1),
                'upperInclusive' => false,
            ];
        }

        return [
            'lower' => sprintf('%d.%d.%d.0', $fixed[0], $fixed[1], $fixed[2]),
            'lowerInclusive' => true,
            'upper' => sprintf('%d.%d.%d.0-dev', $fixed[0], $fixed[1], $fixed[2] + 1),
            'upperInclusive' => false,
        ];
    }

    /**
     * @return array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool}|null
     */
    private static function hyphenUpperBound(string $rawHigh, bool $allowDevSuffix): ?array
    {
        $clean = ltrim(trim($rawHigh), 'vV');
        if (preg_match('/^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:[-.](.+))?$/', $clean, $m) !== 1) {
            return null;
        }

        $hasMinor = isset($m[2]) && $m[2] !== '';
        $hasPatch = isset($m[3]) && $m[3] !== '';
        $hasExtra = isset($m[5]) && $m[5] !== '';

        // Partial right-hand hyphen bound (e.g. `1.0 - 2.0` => `< 2.1.0.0-dev`, `1.0 - 2` => `< 3.0.0.0-dev`)
        if (!$hasPatch && !$hasExtra) {
            $major = (int) $m[1];
            if (!$hasMinor) {
                return ['lower' => null, 'lowerInclusive' => false, 'upper' => sprintf('%d.0.0.0-dev', $major + 1), 'upperInclusive' => false];
            }

            return ['lower' => null, 'lowerInclusive' => false, 'upper' => sprintf('%d.%d.0.0-dev', $major, ((int) $m[2]) + 1), 'upperInclusive' => false];
        }

        $norm = self::normalizeCanonicalVersion($clean, true, $allowDevSuffix);
        if ($norm === null) {
            return null;
        }

        return ['lower' => null, 'lowerInclusive' => false, 'upper' => $norm, 'upperInclusive' => true];
    }

    /**
     * Normalizes a semver string to a canonical 4-segment `M.m.p.b[-pre]` format so PHP's
     * `version_compare()` produces exact results across 1-, 2-, 3-, and 4-segment versions.
     */
    private static function normalizeCanonicalVersion(string $raw, bool $allowSingleMajor, bool $allowDevSuffix): ?string
    {
        $clean = ltrim(trim($raw), 'vV');
        if ($clean === '') {
            return null;
        }

        $plusPos = strpos($clean, '+');
        if ($plusPos !== false) {
            $clean = substr($clean, 0, $plusPos);
        }

        $lowerClean = strtolower($clean);
        if (str_starts_with($lowerClean, 'dev-') || str_contains($lowerClean, '9999999')) {
            return null;
        }
        if (!$allowDevSuffix && str_ends_with($lowerClean, '-dev')) {
            return null;
        }

        $pattern = $allowSingleMajor
            ? '/^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z][0-9A-Za-z.-]*)|\.?((?:alpha|beta|rc|patch|pl|dev)[0-9A-Za-z.-]*))?$/i'
            : '/^(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z][0-9A-Za-z.-]*)|\.?((?:alpha|beta|rc|patch|pl|dev)[0-9A-Za-z.-]*))?$/i';

        if (preg_match($pattern, $clean, $m) !== 1) {
            return null;
        }

        $major = (int) $m[1];
        $minor = isset($m[2]) && $m[2] !== '' ? (int) $m[2] : 0;
        $patch = isset($m[3]) && $m[3] !== '' ? (int) $m[3] : 0;
        $build = isset($m[4]) && $m[4] !== '' ? (int) $m[4] : 0;
        $pre = '';
        if (isset($m[5]) && $m[5] !== '') {
            $pre = '-' . $m[5];
        } elseif (isset($m[6]) && $m[6] !== '') {
            $pre = '-' . $m[6];
        }

        return sprintf('%d.%d.%d.%d%s', $major, $minor, $patch, $build, $pre);
    }

    /**
     * @param array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool} $a
     * @param array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool} $b
     * @return array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool}|null
     */
    private static function intersectIntervals(array $a, array $b): ?array
    {
        if ($a['lower'] === null) {
            $lower = $b['lower'];
            $lowerInc = $b['lowerInclusive'];
        } elseif ($b['lower'] === null) {
            $lower = $a['lower'];
            $lowerInc = $a['lowerInclusive'];
        } else {
            $cmp = version_compare($a['lower'], $b['lower']);
            if ($cmp > 0) {
                $lower = $a['lower'];
                $lowerInc = $a['lowerInclusive'];
            } elseif ($cmp < 0) {
                $lower = $b['lower'];
                $lowerInc = $b['lowerInclusive'];
            } else {
                $lower = $a['lower'];
                $lowerInc = $a['lowerInclusive'] && $b['lowerInclusive'];
            }
        }

        if ($a['upper'] === null) {
            $upper = $b['upper'];
            $upperInc = $b['upperInclusive'];
        } elseif ($b['upper'] === null) {
            $upper = $a['upper'];
            $upperInc = $a['upperInclusive'];
        } else {
            $cmp = version_compare($a['upper'], $b['upper']);
            if ($cmp < 0) {
                $upper = $a['upper'];
                $upperInc = $a['upperInclusive'];
            } elseif ($cmp > 0) {
                $upper = $b['upper'];
                $upperInc = $b['upperInclusive'];
            } else {
                $upper = $a['upper'];
                $upperInc = $a['upperInclusive'] && $b['upperInclusive'];
            }
        }

        if ($lower !== null && $upper !== null) {
            $cmpBounds = version_compare($lower, $upper);
            if ($cmpBounds > 0 || ($cmpBounds === 0 && (!$lowerInc || !$upperInc))) {
                return null;
            }
        }

        return [
            'lower' => $lower,
            'lowerInclusive' => $lowerInc,
            'upper' => $upper,
            'upperInclusive' => $upperInc,
        ];
    }

    /**
     * Merges overlapping or contiguous version intervals into canonical disjoint intervals.
     *
     * @param list<array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool}> $intervals
     * @return list<array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool}>
     */
    private static function mergeIntervals(array $intervals): array
    {
        if (count($intervals) <= 1) {
            return $intervals;
        }

        usort($intervals, static function (array $a, array $b): int {
            if ($a['lower'] === null && $b['lower'] === null) {
                return 0;
            }
            if ($a['lower'] === null) {
                return -1;
            }
            if ($b['lower'] === null) {
                return 1;
            }
            $cmp = version_compare($a['lower'], $b['lower']);
            if ($cmp !== 0) {
                return $cmp;
            }
            if ($a['lowerInclusive'] === $b['lowerInclusive']) {
                return 0;
            }

            return $a['lowerInclusive'] ? -1 : 1;
        });

        $merged = [$intervals[0]];
        $total = count($intervals);
        for ($i = 1; $i < $total; $i++) {
            $next = $intervals[$i];
            $lastIdx = count($merged) - 1;
            $curr = $merged[$lastIdx];

            if ($curr['upper'] === null) {
                continue;
            }

            $canMerge = false;
            if ($next['lower'] === null) {
                $canMerge = true;
            } else {
                $cmp = version_compare($next['lower'], $curr['upper']);
                if ($cmp < 0 || ($cmp === 0 && ($curr['upperInclusive'] || $next['lowerInclusive']))) {
                    $canMerge = true;
                }
            }

            if (!$canMerge) {
                $merged[] = $next;
                continue;
            }

            if ($next['upper'] === null) {
                $merged[$lastIdx]['upper'] = null;
                $merged[$lastIdx]['upperInclusive'] = false;
            } else {
                $upperCmp = version_compare($next['upper'], $curr['upper']);
                if ($upperCmp > 0) {
                    $merged[$lastIdx]['upper'] = $next['upper'];
                    $merged[$lastIdx]['upperInclusive'] = $next['upperInclusive'];
                } elseif ($upperCmp === 0) {
                    $merged[$lastIdx]['upperInclusive'] = $curr['upperInclusive'] || $next['upperInclusive'];
                }
            }
        }

        return $merged;
    }

    /**
     * @param array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool} $interval
     */
    private static function isExactPointInterval(array $interval): bool
    {
        return $interval['lower'] !== null
            && $interval['upper'] !== null
            && $interval['lowerInclusive']
            && $interval['upperInclusive']
            && version_compare($interval['lower'], $interval['upper']) === 0;
    }

    /**
     * @param list<array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool}> $intervals
     */
    private static function isVersionInIntervals(string $canonicalVersion, array $intervals): bool
    {
        foreach ($intervals as $iv) {
            if ($iv['lower'] !== null) {
                $cmpLow = version_compare($canonicalVersion, $iv['lower']);
                if ($iv['lowerInclusive'] ? $cmpLow < 0 : $cmpLow <= 0) {
                    continue;
                }
            }
            if ($iv['upper'] !== null) {
                $cmpHigh = version_compare($canonicalVersion, $iv['upper']);
                if ($iv['upperInclusive'] ? $cmpHigh > 0 : $cmpHigh >= 0) {
                    continue;
                }
            }

            return true;
        }

        return false;
    }

    /**
     * Checks whether an upper-bounded constraint interval is completely covered by one of
     * the merged affected intervals (so even the highest allowed version cannot reach a patch).
     *
     * @param array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool} $branch
     * @param list<array{lower: ?string, lowerInclusive: bool, upper: ?string, upperInclusive: bool}> $mergedAffected
     */
    private static function isRangeCoveredByIntervals(array $branch, array $mergedAffected): bool
    {
        if ($branch['upper'] === null) {
            return false;
        }

        foreach ($mergedAffected as $affected) {
            // Check upper bound: branch upper must not exceed affected upper
            if ($affected['upper'] !== null) {
                $cmpUpper = version_compare($branch['upper'], $affected['upper']);
                if ($cmpUpper > 0) {
                    continue;
                }
                if ($cmpUpper === 0 && $branch['upperInclusive'] && !$affected['upperInclusive']) {
                    continue;
                }
            }

            // Check lower bound
            if ($affected['lower'] === null) {
                return true;
            }

            if ($branch['lower'] !== null) {
                $cmpLower = version_compare($branch['lower'], $affected['lower']);
                if ($cmpLower > 0) {
                    return true;
                }
                if ($cmpLower === 0 && (!$branch['lowerInclusive'] || $affected['lowerInclusive'])) {
                    return true;
                }
            } else {
                // Constraint is only upper-bounded (e.g. `<6.5`): ensure it overlaps the affected interval
                $cmpOverlap = version_compare($affected['lower'], $branch['upper']);
                if ($cmpOverlap < 0 || ($cmpOverlap === 0 && $branch['upperInclusive'] && $affected['lowerInclusive'])) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Resolves a trusted system `composer` executable (explicitly configured binary or PATH).
     * Never executes a repository-local `composer.phar` or any binary inside the scanned project directory.
     * On Windows, prioritizes `composer.phar` (directly on PATH or sibling next to `composer.bat`/`composer.cmd`)
     * invoked via `[PHP_BINARY, $pharPath]` to bypass `cmd.exe` shell parsing completely.
     *
     * @return list<string>|null
     */
    private function resolveComposerCommand(string $rootDir, ?bool $isWindowsOverride = null, ?string $pathEnvOverride = null): ?array
    {
        $isWindows = $isWindowsOverride ?? (DIRECTORY_SEPARATOR === '\\');
        $realRoot = realpath($rootDir);

        if ($this->composerBinary !== null) {
            if (is_file($this->composerBinary) && ($isWindows || is_executable($this->composerBinary))) {
                $lowerBin = strtolower($this->composerBinary);
                if (str_ends_with($lowerBin, '.phar')) {
                    return [PHP_BINARY, $this->composerBinary];
                }
                if ($isWindows && (str_ends_with($lowerBin, '.bat') || str_ends_with($lowerBin, '.cmd'))) {
                    $siblingPhar = $this->findSiblingComposerPhar($this->composerBinary, $realRoot);
                    if ($siblingPhar !== null) {
                        return [PHP_BINARY, $siblingPhar];
                    }
                    if ($this->containsWindowsCmdMetachars($rootDir)) {
                        return null;
                    }
                }

                return [$this->composerBinary];
            }

            return null;
        }

        $pathEnv = $pathEnvOverride ?? getenv('PATH');
        if (is_string($pathEnv) && $pathEnv !== '') {
            $candidates = $isWindows
                ? ['composer.phar', 'composer.exe', 'composer.bat', 'composer.cmd']
                : ['composer', 'composer.phar'];
            $fallbackBatch = null;

            foreach (explode(PATH_SEPARATOR, $pathEnv) as $dir) {
                $dir = trim($dir, " \t\"'");
                if ($dir === '' || $dir === '.' || !$this->isAbsolutePath($dir) || !is_dir($dir)) {
                    continue;
                }

                $realDir = realpath($dir);
                if ($realDir === false) {
                    continue;
                }

                // Never execute a composer binary located inside the untrusted scanned repository
                if ($realRoot !== false && $this->isPathWithin($realDir, $realRoot)) {
                    continue;
                }

                foreach ($candidates as $name) {
                    $full = rtrim($realDir, '/\\') . DIRECTORY_SEPARATOR . $name;
                    if (!is_file($full) || (!$isWindows && !is_executable($full))) {
                        continue;
                    }
                    $realFull = realpath($full);
                    if ($realFull === false) {
                        continue;
                    }
                    if ($realRoot !== false && $this->isPathWithin($realFull, $realRoot)) {
                        continue;
                    }

                    $lowerName = strtolower($name);
                    if (str_ends_with($lowerName, '.phar')) {
                        return [PHP_BINARY, $realFull];
                    }

                    if ($isWindows && (str_ends_with($lowerName, '.bat') || str_ends_with($lowerName, '.cmd'))) {
                        $siblingPhar = $this->findSiblingComposerPhar($realFull, $realRoot);
                        if ($siblingPhar !== null) {
                            return [PHP_BINARY, $siblingPhar];
                        }
                        if ($fallbackBatch === null && !$this->containsWindowsCmdMetachars($rootDir)) {
                            $fallbackBatch = [$realFull];
                        }
                        continue;
                    }

                    return [$realFull];
                }
            }

            if ($fallbackBatch !== null) {
                return $fallbackBatch;
            }
        }

        return null;
    }

    /**
     * Checks for a trusted sibling `composer.phar` alongside `composer.bat`/`composer.cmd`.
     *
     * @param string|false $realRoot
     */
    private function findSiblingComposerPhar(string $batchPath, $realRoot): ?string
    {
        $sibling = dirname($batchPath) . DIRECTORY_SEPARATOR . 'composer.phar';
        if (!is_file($sibling)) {
            return null;
        }

        $realSibling = realpath($sibling);
        if ($realSibling === false) {
            return null;
        }

        if (is_string($realRoot) && $this->isPathWithin($realSibling, $realRoot)) {
            return null;
        }

        return $realSibling;
    }

    private function containsWindowsCmdMetachars(string $value): bool
    {
        return preg_match('/[&|<>^%!"\r\n]/', $value) === 1;
    }

    /**
     * Returns a safe working directory strictly outside the untrusted scanned repository.
     */
    private function resolveSafeWorkingDir(string $resolvedRoot): string
    {
        $candidates = [
            sys_get_temp_dir(),
            dirname(__DIR__, 2),
            dirname($resolvedRoot),
        ];

        foreach ($candidates as $candidate) {
            if (!is_string($candidate) || $candidate === '' || !is_dir($candidate)) {
                continue;
            }
            $realCandidate = realpath($candidate);
            if ($realCandidate === false) {
                continue;
            }
            if (!$this->isPathWithin($realCandidate, $resolvedRoot)) {
                return $realCandidate;
            }
        }

        return sys_get_temp_dir();
    }

    private function isAbsolutePath(string $path): bool
    {
        return str_starts_with($path, '/')
            || str_starts_with($path, '\\')
            || (strlen($path) >= 3 && ctype_alpha($path[0]) && $path[1] === ':' && ($path[2] === '/' || $path[2] === '\\'));
    }

    private function isPathWithin(string $path, string $dir): bool
    {
        $normPath = str_replace('\\', '/', $path);
        $normDir = rtrim(str_replace('\\', '/', $dir), '/');

        if (DIRECTORY_SEPARATOR === '\\') {
            $normPath = strtolower($normPath);
            $normDir = strtolower($normDir);
        }

        if ($normDir === '') {
            return str_starts_with($normPath, '/');
        }

        return $normPath === $normDir || str_starts_with($normPath, $normDir . '/');
    }

    /**
     * @param list<string> $command
     * @return array{exitCode: int, stdout: string, stderr: string}
     */
    private function runCommand(array $command, string $workingDir): array
    {
        if ($this->runner !== null) {
            $result = ($this->runner)($command, $workingDir);

            return [
                'exitCode' => (int) ($result['exitCode'] ?? ($result['exit_code'] ?? 1)),
                'stdout' => (string) ($result['stdout'] ?? ''),
                'stderr' => (string) ($result['stderr'] ?? ''),
            ];
        }

        $stdoutFile = tmpfile();
        $stderrFile = tmpfile();
        if ($stdoutFile === false || $stderrFile === false) {
            if (is_resource($stdoutFile)) {
                fclose($stdoutFile);
            }
            if (is_resource($stderrFile)) {
                fclose($stderrFile);
            }

            return [
                'exitCode' => 1,
                'stdout' => '',
                'stderr' => 'Failed to allocate temporary files for composer audit process I/O.',
            ];
        }

        $descriptors = [
            0 => ['pipe', 'r'],
            1 => $stdoutFile,
            2 => $stderrFile,
        ];

        try {
            $process = @proc_open($command, $descriptors, $pipes, $workingDir);
            if (!is_resource($process)) {
                return [
                    'exitCode' => 127,
                    'stdout' => '',
                    'stderr' => 'Failed to spawn composer process via proc_open().',
                ];
            }

            if (isset($pipes[0]) && is_resource($pipes[0])) {
                fclose($pipes[0]);
            }

            $deadline = microtime(true) + $this->timeoutSeconds;
            $exitCode = -1;
            $timedOut = false;

            while (true) {
                $status = proc_get_status($process);
                if (!is_array($status) || !$status['running']) {
                    if (is_array($status) && isset($status['exitcode']) && $status['exitcode'] !== -1) {
                        $exitCode = (int) $status['exitcode'];
                    }
                    break;
                }

                if (microtime(true) >= $deadline) {
                    $timedOut = true;
                    @proc_terminate($process);
                    usleep(100000);
                    $afterTerm = proc_get_status($process);
                    if (is_array($afterTerm) && $afterTerm['running']) {
                        @proc_terminate($process, 9);
                    }
                    break;
                }

                usleep(20000);
            }

            $closeCode = proc_close($process);
            if ($exitCode === -1) {
                $exitCode = $closeCode;
            }

            if ($timedOut) {
                return [
                    'exitCode' => 124,
                    'stdout' => '',
                    'stderr' => sprintf('Composer audit timed out after %d seconds.', $this->timeoutSeconds),
                ];
            }

            rewind($stdoutFile);
            rewind($stderrFile);
            $stdout = stream_get_contents($stdoutFile, self::MAX_OUTPUT_BYTES);
            $stderr = stream_get_contents($stderrFile, self::MAX_OUTPUT_BYTES);

            return [
                'exitCode' => $exitCode,
                'stdout' => is_string($stdout) ? $stdout : '',
                'stderr' => is_string($stderr) ? $stderr : '',
            ];
        } finally {
            fclose($stdoutFile);
            fclose($stderrFile);
        }
    }
}
