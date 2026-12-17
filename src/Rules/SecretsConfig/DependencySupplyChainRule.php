<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\SecretsConfig;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Core\TargetType;

/**
 * Offline dependency & supply-chain security analyzer for composer.json, composer.lock,
 * package.json, and package-lock.json. Flags insecure transport/TLS settings, wildcard
 * plugin execution, remote pipe install scripts, dev/debug packages in production,
 * missing npm lockfile integrity hashes, and curated high-impact CVEs.
 */
final class DependencySupplyChainRule extends AbstractRule
{
    private const SUPPORTED_FILES = [
        'composer.json',
        'composer.lock',
        'package.json',
        'package-lock.json',
    ];

    /** @var list<string> */
    private const PROD_FORBIDDEN_COMPOSER_PACKAGES = [
        'phpunit/phpunit',
        'barryvdh/laravel-debugbar',
        'spatie/laravel-ignition',
        'facade/ignition',
    ];

    /**
     * Curated offline critical/high CVE ranges for PHP/Composer packages.
     *
     * @var list<array{
     *   package: string,
     *   min: ?string,
     *   max_exclusive: ?string,
     *   max_inclusive: ?string,
     *   cve: string,
     *   severity: string,
     *   summary: string,
     *   fixed: string
     * }>
     */
    private const COMPOSER_ADVISORIES = [
        [
            'package' => 'laravel/framework',
            'min' => null,
            'max_exclusive' => '10.48.29',
            'max_inclusive' => null,
            'cve' => 'CVE-2025-27515',
            'severity' => Severity::CRITICAL,
            'summary' => 'File validation wildcard bypass enabling malicious file uploads on Laravel < 10.48.29',
            'fixed' => '10.48.29',
        ],
        [
            'package' => 'laravel/framework',
            'min' => '11.0.0',
            'max_exclusive' => null,
            'max_inclusive' => '11.44.0',
            'cve' => 'CVE-2025-27515',
            'severity' => Severity::CRITICAL,
            'summary' => 'File validation wildcard bypass enabling malicious file uploads on Laravel 11.0.0 - 11.44.0',
            'fixed' => '11.44.1',
        ],
        [
            'package' => 'laravel/reverb',
            'min' => null,
            'max_exclusive' => '1.7.0',
            'max_inclusive' => null,
            'cve' => 'CVE-2026-23524',
            'severity' => Severity::CRITICAL,
            'summary' => 'Remote Code Execution via unsafe unserialize() on Redis Pub/Sub messages in laravel/reverb < 1.7.0 (CVSS 9.8)',
            'fixed' => '1.7.0',
        ],
        [
            'package' => 'symfony/http-foundation',
            'min' => null,
            'max_exclusive' => '5.4.46',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-50345',
            'severity' => Severity::HIGH,
            'summary' => 'HTTP Request/Host header and PathInfo handling vulnerability in symfony/http-foundation < 5.4.46',
            'fixed' => '5.4.46',
        ],
        [
            'package' => 'symfony/http-foundation',
            'min' => '6.0.0',
            'max_exclusive' => '6.4.14',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-50345',
            'severity' => Severity::HIGH,
            'summary' => 'HTTP Request/Host header and PathInfo handling vulnerability in symfony/http-foundation 6.0.0 - < 6.4.14',
            'fixed' => '6.4.14',
        ],
        [
            'package' => 'symfony/http-foundation',
            'min' => '7.0.0',
            'max_exclusive' => '7.1.7',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-50345',
            'severity' => Severity::HIGH,
            'summary' => 'HTTP Request/Host header and PathInfo handling vulnerability in symfony/http-foundation 7.0.0 - < 7.1.7',
            'fixed' => '7.1.7',
        ],
        [
            'package' => 'symfony/runtime',
            'min' => null,
            'max_exclusive' => '5.4.46',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-50340',
            'severity' => Severity::HIGH,
            'summary' => 'Untrusted argv/query-string environment override (register_argc_argv) in symfony/runtime < 5.4.46',
            'fixed' => '5.4.46',
        ],
        [
            'package' => 'symfony/runtime',
            'min' => '6.0.0',
            'max_exclusive' => '6.4.14',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-50340',
            'severity' => Severity::HIGH,
            'summary' => 'Untrusted argv/query-string environment override (register_argc_argv) in symfony/runtime 6.0.0 - < 6.4.14',
            'fixed' => '6.4.14',
        ],
        [
            'package' => 'symfony/runtime',
            'min' => '7.0.0',
            'max_exclusive' => '7.1.7',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-50340',
            'severity' => Severity::HIGH,
            'summary' => 'Untrusted argv/query-string environment override (register_argc_argv) in symfony/runtime 7.0.0 - < 7.1.7',
            'fixed' => '7.1.7',
        ],
        [
            'package' => 'twig/twig',
            'min' => '2.0.0',
            'max_exclusive' => '2.16.1',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-45411',
            'severity' => Severity::HIGH,
            'summary' => 'Template sandbox / inclusion security bypass in twig/twig 2.0.0 - < 2.16.1',
            'fixed' => '2.16.1',
        ],
        [
            'package' => 'twig/twig',
            'min' => '3.0.0',
            'max_exclusive' => '3.11.2',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-45411',
            'severity' => Severity::HIGH,
            'summary' => 'Template sandbox / inclusion security bypass in twig/twig 3.0.0 - < 3.11.2',
            'fixed' => '3.11.2',
        ],
        [
            'package' => 'twig/twig',
            'min' => '3.12.0',
            'max_exclusive' => '3.14.0',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-45411',
            'severity' => Severity::HIGH,
            'summary' => 'Template sandbox / inclusion security bypass in twig/twig 3.12.0 - < 3.14.0',
            'fixed' => '3.14.0',
        ],
        [
            'package' => 'guzzlehttp/guzzle',
            'min' => '6.0.0',
            'max_exclusive' => '6.5.8',
            'max_inclusive' => null,
            'cve' => 'CVE-2022-31090',
            'severity' => Severity::HIGH,
            'summary' => 'Cross-origin Authorization and Cookie header leakage on redirect in guzzlehttp/guzzle 6.0.0 - < 6.5.8',
            'fixed' => '6.5.8',
        ],
        [
            'package' => 'guzzlehttp/guzzle',
            'min' => '7.0.0',
            'max_exclusive' => '7.4.5',
            'max_inclusive' => null,
            'cve' => 'CVE-2022-31090',
            'severity' => Severity::HIGH,
            'summary' => 'Cross-origin Authorization and Cookie header leakage on redirect in guzzlehttp/guzzle 7.0.0 - < 7.4.5',
            'fixed' => '7.4.5',
        ],
    ];

    /**
     * Curated offline critical/high CVE ranges for JS/npm packages.
     *
     * @var list<array{
     *   package: string,
     *   min: ?string,
     *   max_exclusive: ?string,
     *   max_inclusive: ?string,
     *   cve: string,
     *   severity: string,
     *   summary: string,
     *   fixed: string
     * }>
     */
    private const NPM_ADVISORIES = [
        [
            'package' => 'axios',
            'min' => '1.3.2',
            'max_exclusive' => '1.7.4',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-39338',
            'severity' => Severity::HIGH,
            'summary' => 'Server-Side Request Forgery (SSRF) and credential leakage in axios 1.3.2 - < 1.7.4',
            'fixed' => '1.7.4',
        ],
        [
            'package' => 'dompurify',
            'min' => '2.0.0',
            'max_exclusive' => '2.5.4',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-45801',
            'severity' => Severity::HIGH,
            'summary' => 'Prototype pollution / mXSS sanitization bypass in dompurify 2.0.0 - < 2.5.4',
            'fixed' => '2.5.4',
        ],
        [
            'package' => 'dompurify',
            'min' => '3.0.0',
            'max_exclusive' => '3.1.3',
            'max_inclusive' => null,
            'cve' => 'CVE-2024-45801',
            'severity' => Severity::HIGH,
            'summary' => 'Prototype pollution / mXSS sanitization bypass in dompurify 3.0.0 - < 3.1.3',
            'fixed' => '3.1.3',
        ],
        [
            'package' => 'vite',
            'min' => '4.0.0',
            'max_exclusive' => '4.5.10',
            'max_inclusive' => null,
            'cve' => 'CVE-2025-30208',
            'severity' => Severity::HIGH,
            'summary' => 'Arbitrary file read bypass via `@fs` and `?raw??` query in vite 4.0.0 - < 4.5.10',
            'fixed' => '4.5.10',
        ],
        [
            'package' => 'vite',
            'min' => '5.0.0',
            'max_exclusive' => '5.4.15',
            'max_inclusive' => null,
            'cve' => 'CVE-2025-30208',
            'severity' => Severity::HIGH,
            'summary' => 'Arbitrary file read bypass via `@fs` and `?raw??` query in vite 5.0.0 - < 5.4.15',
            'fixed' => '5.4.15',
        ],
        [
            'package' => 'vite',
            'min' => '6.0.0',
            'max_exclusive' => null,
            'max_inclusive' => '6.2.2',
            'cve' => 'CVE-2025-30208',
            'severity' => Severity::HIGH,
            'summary' => 'Arbitrary file read bypass via `@fs` and `?raw??` query in vite 6.0.0 - 6.2.2',
            'fixed' => '6.2.3',
        ],
        [
            'package' => 'lodash',
            'min' => null,
            'max_exclusive' => '4.17.21',
            'max_inclusive' => null,
            'cve' => 'CVE-2021-23337',
            'severity' => Severity::HIGH,
            'summary' => 'Command injection and prototype pollution vulnerabilities in lodash < 4.17.21',
            'fixed' => '4.17.21',
        ],
        [
            'package' => 'jsonwebtoken',
            'min' => null,
            'max_exclusive' => '9.0.0',
            'max_inclusive' => null,
            'cve' => 'CVE-2022-23529',
            'severity' => Severity::CRITICAL,
            'summary' => 'Arbitrary file write / RCE and algorithm verification flaws in jsonwebtoken < 9.0.0',
            'fixed' => '9.0.0',
        ],
        [
            'package' => 'serialize-javascript',
            'min' => null,
            'max_exclusive' => '3.1.0',
            'max_inclusive' => null,
            'cve' => 'CVE-2020-7660',
            'severity' => Severity::CRITICAL,
            'summary' => 'Remote Code Execution via unsafe serialization in serialize-javascript < 3.1.0',
            'fixed' => '3.1.0',
        ],
    ];

    public function id(): string
    {
        return 'DEPENDENCY_SUPPLY_CHAIN';
    }

    public function title(): string
    {
        return 'Dependency supply-chain risk or vulnerable locked package';
    }

    public function description(): string
    {
        return 'Detects insecure Composer/npm supply-chain settings (disabled TLS/HTTPS, wildcard allow-plugins, remote pipe install scripts, missing integrity hashes, dev tools in production) and curated critical CVEs.';
    }

    public function category(): Category
    {
        return Category::secretsConfig();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::high();
    }

    public function cwe(): ?string
    {
        return 'CWE-1104';
    }

    public function owasp(): ?string
    {
        return 'A06:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        if (!$target->isFile()) {
            return false;
        }

        $base = strtolower(basename(str_replace('\\', '/', $target->relativePath)));

        return in_array($base, self::SUPPORTED_FILES, true);
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $decoded = json_decode($target->content, true);
        if (!is_array($decoded)) {
            return [];
        }

        $base = strtolower(basename(str_replace('\\', '/', $target->relativePath)));
        $customAdvisories = $this->loadCustomAdvisories($context);

        switch ($base) {
            case 'composer.json':
                return $this->analyzeComposerJson($target, $decoded, $context);
            case 'composer.lock':
                return $this->analyzeComposerLock($target, $decoded, $customAdvisories['composer'], $context);
            case 'package.json':
                return $this->analyzePackageJson($target, $decoded, $customAdvisories['npm']);
            case 'package-lock.json':
                return $this->analyzePackageLockJson($target, $decoded, $customAdvisories['npm']);
            default:
                return [];
        }
    }

    /**
     * @param array<string, mixed> $data
     * @return list<Finding>
     */
    private function analyzeComposerJson(ScanTarget $target, array $data, ScanContext $context): array
    {
        $findings = [];
        $config = isset($data['config']) && is_array($data['config']) ? $data['config'] : [];

        if (($config['secure-http'] ?? null) === false) {
            $line = $this->findLine($target, '"secure-http"');
            $findings[] = $this->finding(
                $target,
                'composer.json sets "config.secure-http": false, allowing Composer to download packages over unencrypted HTTP (MITM supply-chain tampering).',
                'Remove "secure-http": false or set it to true and use HTTPS repository URLs.',
                $line,
                $line !== null ? $target->lineAt($line) : '"secure-http": false',
                Severity::critical()
            );
        }

        if (($config['disable-tls'] ?? null) === true) {
            $line = $this->findLine($target, '"disable-tls"');
            $findings[] = $this->finding(
                $target,
                'composer.json sets "config.disable-tls": true, disabling TLS encryption and certificate verification for package downloads.',
                'Remove "disable-tls": true so Composer verifies TLS certificates for all package registries.',
                $line,
                $line !== null ? $target->lineAt($line) : '"disable-tls": true',
                Severity::critical()
            );
        }

        $allowPlugins = $config['allow-plugins'] ?? null;
        $hasWildcardAllowPlugins = $allowPlugins === true
            || (is_array($allowPlugins) && ($allowPlugins['*'] ?? null) === true);
        if ($hasWildcardAllowPlugins) {
            $line = $this->findLine($target, '"allow-plugins"');
            $isMapWildcard = is_array($allowPlugins);
            $findings[] = $this->finding(
                $target,
                $isMapWildcard
                    ? 'composer.json sets "config.allow-plugins": {"*": true} (wildcard), permitting any transitive Composer dependency to execute arbitrary PHP plugin code during install/update.'
                    : 'composer.json sets "config.allow-plugins": true (wildcard), permitting any transitive Composer dependency to execute arbitrary PHP plugin code during install/update.',
                'Replace wildcard allow-plugins with an explicit allowlist map such as {"vendor/trusted-plugin": true}.',
                $line,
                $line !== null ? $target->lineAt($line) : ($isMapWildcard ? '"allow-plugins": {"*": true}' : '"allow-plugins": true'),
                Severity::high()
            );
        }

        // Insecure http:// URLs in repositories
        if (isset($data['repositories']) && is_array($data['repositories'])) {
            foreach ($data['repositories'] as $repo) {
                if (!is_array($repo) || !isset($repo['url']) || !is_string($repo['url'])) {
                    continue;
                }
                if ($this->isInsecureHttpUrl($repo['url'])) {
                    $line = $this->findLine($target, $repo['url']);
                    $findings[] = $this->finding(
                        $target,
                        sprintf('composer.json configures a non-localhost plaintext HTTP repository URL ("%s"), exposing dependency downloads to MITM tampering.', $repo['url']),
                        'Use HTTPS for all remote Composer repositories.',
                        $line,
                        $line !== null ? $target->lineAt($line) : $repo['url'],
                        Severity::high()
                    );
                }
            }
        }

        // minimum-stability: dev without prefer-stable: true
        $minStability = isset($data['minimum-stability']) && is_string($data['minimum-stability'])
            ? strtolower(trim($data['minimum-stability']))
            : '';
        $preferStable = ($data['prefer-stable'] ?? false) === true;
        if ($minStability === 'dev' && !$preferStable) {
            $line = $this->findLine($target, '"minimum-stability"');
            $findings[] = $this->finding(
                $target,
                'composer.json sets "minimum-stability": "dev" without "prefer-stable": true, allowing unstable development branches to be pulled into production builds.',
                'Set "minimum-stability": "stable" or enable "prefer-stable": true.',
                $line,
                $line !== null ? $target->lineAt($line) : '"minimum-stability": "dev"',
                Severity::medium()
            );
        }

        // Unpinned wildcard or dev branch constraints in production `require` (NEVER require-dev)
        if (isset($data['require']) && is_array($data['require'])) {
            $localPathRepoInfo = $this->collectLocalPathRepositoryInfo($target, $data, $context);
            $requireStart = $this->findLine($target, '"require"') ?? 1;
            foreach ($data['require'] as $pkg => $constraint) {
                if (!is_string($pkg) || !is_string($constraint)) {
                    continue;
                }
                // Skip platform requirements (`php`, `ext-*`, `lib-*`, `composer-*-api`)
                if (!str_contains($pkg, '/')) {
                    continue;
                }
                if ($this->isLocalPathRepositoryPackage($pkg, $localPathRepoInfo)) {
                    continue;
                }
                $norm = strtolower(trim($constraint));
                if (
                    $norm === '*'
                    || str_starts_with($norm, 'dev-')
                    || str_contains($norm, '@dev')
                    || preg_match('/(?:^|[\s|,])dev-/i', $norm) === 1
                    || preg_match('/-dev(?:$|[\s|,])/i', $norm) === 1
                ) {
                    $line = $this->findLine($target, '"' . $pkg . '"', $requireStart);
                    $findings[] = $this->finding(
                        $target,
                        sprintf('Production Composer dependency "%s" uses an unpinned constraint "%s" in "require", risking unreviewed breaking or compromised updates.', $pkg, $constraint),
                        sprintf('Pin "%s" to a tagged semver constraint (for example "^1.0") instead of "%s".', $pkg, $constraint),
                        $line,
                        $line !== null ? $target->lineAt($line) : sprintf('"%s": "%s"', $pkg, $constraint),
                        Severity::medium()
                    );
                }
            }
        }

        // Remote pipe-to-shell scripts in composer.json `scripts`
        if (isset($data['scripts']) && is_array($data['scripts'])) {
            $scriptsStart = $this->findLine($target, '"scripts"') ?? 1;
            foreach ($this->flattenScriptCommands($data['scripts']) as $entry) {
                if ($this->hasRemotePipeShell($entry['command'])) {
                    $line = $this->findLine($target, $entry['command'], $scriptsStart)
                        ?? $this->findLine($target, '"' . $entry['hook'] . '"', $scriptsStart);
                    $findings[] = $this->finding(
                        $target,
                        sprintf('Composer script "%s" pipes a remote download directly into a shell interpreter (%s), creating a critical supply-chain RCE risk.', $entry['hook'], $this->truncateSnippet($entry['command'], 90)),
                        'Avoid curling/wget-piping remote scripts into sh/bash; vendor pinned, checksum-verified tooling instead.',
                        $line,
                        $line !== null ? $target->lineAt($line) : $entry['command'],
                        Severity::critical()
                    );
                }
            }
        }

        return $findings;
    }

    /**
     * @param array<string, mixed> $data
     * @param list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}> $extraAdvisories
     * @return list<Finding>
     */
    private function analyzeComposerLock(ScanTarget $target, array $data, array $extraAdvisories, ScanContext $context): array
    {
        $findings = [];
        // Deduplicate with live COMPOSER_DEPENDENCY_CVE ONLY when live composer audit ran for THIS exact composer.lock path
        $advisories = $this->hasLiveComposerAudit($target, $context)
            ? $extraAdvisories
            : array_merge(self::COMPOSER_ADVISORIES, $extraAdvisories);
        /** @var array{prod: array<string, int>, dev: array<string, int>}|null $lineIndex */
        $lineIndex = null;

        // Production packages ONLY for dev/debug package check & CVEs
        $prodPackages = isset($data['packages']) && is_array($data['packages']) ? $data['packages'] : [];
        foreach ($prodPackages as $pkg) {
            if (!is_array($pkg)) {
                continue;
            }
            $name = isset($pkg['name']) && is_string($pkg['name']) ? trim($pkg['name']) : '';
            if ($name === '') {
                continue;
            }
            $lowerName = strtolower($name);
            $version = isset($pkg['version']) && is_string($pkg['version']) ? trim($pkg['version']) : '';

            // 1. Dev/debug-only packages installed in production `packages`
            if (in_array($lowerName, self::PROD_FORBIDDEN_COMPOSER_PACKAGES, true)) {
                $pkgLine = $this->resolveComposerLockLine($target, $lineIndex, $lowerName, false);
                $findings[] = $this->finding(
                    $target,
                    sprintf('Development/debugging package "%s" (%s) is installed in production "packages" in composer.lock instead of "packages-dev".', $name, $version !== '' ? $version : 'unknown'),
                    sprintf('Move "%s" to "require-dev" (`composer remove %s && composer require --dev %s`) and deploy with `--no-dev`.', $name, $name, $name),
                    $pkgLine,
                    sprintf('"%s": "%s" (production)', $name, $version),
                    Severity::high()
                );
            }

            // 2. Offline curated CVE checks (skipped when live `composer audit` ran)
            if ($version !== '' && $advisories !== []) {
                foreach ($this->matchAdvisories($lowerName, $version, $advisories) as $adv) {
                    $pkgLine = $this->resolveComposerLockLine($target, $lineIndex, $lowerName, false);
                    $findings[] = $this->finding(
                        $target,
                        sprintf('Locked Composer package "%s" version %s is vulnerable to %s: %s.', $name, $version, $adv['cve'], $adv['summary']),
                        sprintf('Upgrade "%s" to version %s or newer and regenerate composer.lock.', $name, $adv['fixed']),
                        $pkgLine,
                        sprintf('"%s": "%s" (%s)', $name, $version, $adv['cve']),
                        Severity::tryFrom($adv['severity']) ?? Severity::high(),
                        sprintf('Vulnerable Composer package "%s" (%s)', $name, $adv['cve']),
                        [
                            'package' => $name,
                            'version' => $version,
                            'cve' => $adv['cve'],
                            'fixed_version' => $adv['fixed'],
                        ]
                    );
                }
            }

            // 3. Insecure http:// or git:// dist/source URLs
            $this->checkComposerLockUrls($target, $pkg, $name, $lowerName, false, $lineIndex, $findings);
        }

        // Also check `packages-dev` ONLY for insecure plaintext download URLs (never flag dev packages as prod)
        $devPackages = isset($data['packages-dev']) && is_array($data['packages-dev']) ? $data['packages-dev'] : [];
        foreach ($devPackages as $pkg) {
            if (!is_array($pkg)) {
                continue;
            }
            $name = isset($pkg['name']) && is_string($pkg['name']) ? trim($pkg['name']) : '';
            if ($name === '') {
                continue;
            }
            $this->checkComposerLockUrls($target, $pkg, $name, strtolower($name), true, $lineIndex, $findings);
        }

        return $findings;
    }

    /**
     * @param array<string, mixed> $pkg
     * @param array{prod: array<string, int>, dev: array<string, int>}|null $lineIndex
     * @param list<Finding> $findings
     */
    private function checkComposerLockUrls(
        ScanTarget $target,
        array $pkg,
        string $name,
        string $lowerName,
        bool $isDev,
        ?array &$lineIndex,
        array &$findings
    ): void {
        foreach (['dist', 'source'] as $origin) {
            if (!isset($pkg[$origin]) || !is_array($pkg[$origin])) {
                continue;
            }
            $url = $pkg[$origin]['url'] ?? null;
            if (!is_string($url) || !$this->isInsecureHttpUrl($url)) {
                continue;
            }
            $pkgLine = $this->resolveComposerLockLine($target, $lineIndex, $lowerName, $isDev);
            $line = $this->findUrlNearLine($target, $url, $pkgLine, 120) ?? $pkgLine;
            $findings[] = $this->finding(
                $target,
                sprintf('Composer lock entry for "%s" fetches %s artifact over unencrypted HTTP/Git transport ("%s").', $name, $origin, $url),
                'Switch the repository/mirror URL to HTTPS and re-lock dependencies.',
                $line,
                $line !== null ? $target->lineAt($line) : $url,
                Severity::high()
            );
        }
    }

    /**
     * @param array<string, mixed> $data
     * @param list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}> $extraAdvisories
     * @return list<Finding>
     */
    private function analyzePackageJson(ScanTarget $target, array $data, array $extraAdvisories): array
    {
        $findings = [];
        $advisories = array_merge(self::NPM_ADVISORIES, $extraAdvisories);

        // 1. Malicious lifecycle scripts (preinstall / postinstall / install / prepare / etc.)
        if (isset($data['scripts']) && is_array($data['scripts'])) {
            $scriptsStart = $this->findLine($target, '"scripts"') ?? 1;
            foreach ($data['scripts'] as $hook => $cmd) {
                if (!is_string($hook) || !is_string($cmd)) {
                    continue;
                }
                if ($this->hasRemotePipeShell($cmd)) {
                    $line = $this->findLine($target, '"' . $hook . '"', $scriptsStart)
                        ?? $this->findLine($target, $cmd, $scriptsStart);
                    $findings[] = $this->finding(
                        $target,
                        sprintf('package.json script "%s" pipes a remote download directly into a shell (%s), posing a critical supply-chain RCE risk.', $hook, $this->truncateSnippet($cmd, 90)),
                        'Remove remote curl|sh / wget|bash commands from npm lifecycle hooks and ship verified package dependencies instead.',
                        $line,
                        $line !== null ? $target->lineAt($line) : sprintf('"%s": "%s"', $hook, $cmd),
                        Severity::critical()
                    );
                }
            }
        }

        // 2. Non-localhost http:// dependency URLs & exact vulnerable pins
        $depSections = ['dependencies', 'devDependencies', 'optionalDependencies', 'overrides', 'resolutions'];
        foreach ($depSections as $section) {
            if (!isset($data[$section]) || !is_array($data[$section])) {
                continue;
            }
            $sectionStart = $this->findLine($target, '"' . $section . '"') ?? 1;
            foreach ($data[$section] as $pkg => $spec) {
                if (!is_string($pkg) || !is_string($spec)) {
                    continue;
                }
                $trimmedSpec = trim($spec);
                if ($this->isInsecureHttpUrl($trimmedSpec)) {
                    $line = $this->findLine($target, $trimmedSpec, $sectionStart)
                        ?? $this->findLine($target, '"' . $pkg . '"', $sectionStart);
                    $findings[] = $this->finding(
                        $target,
                        sprintf('package.json "%s.%s" references a non-localhost plaintext HTTP URL ("%s").', $section, $pkg, $trimmedSpec),
                        'Use an HTTPS URL or a verified npm registry semver version.',
                        $line,
                        $line !== null ? $target->lineAt($line) : sprintf('"%s": "%s"', $pkg, $trimmedSpec),
                        Severity::high()
                    );
                    continue;
                }

                // Only check exact pinned versions in package.json (including npm aliases like "my-axios": "npm:axios@1.6.5")
                // so semver ranges like ^1.6.0 (resolved safely in lockfile) do not false-positive
                $resolvedPkg = $pkg;
                $exactVersion = null;
                if (preg_match('/^npm:(.+)@=?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/i', $trimmedSpec, $am) === 1) {
                    $resolvedPkg = trim($am[1]);
                    $exactVersion = $am[2];
                } elseif (preg_match('/^=?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/', $trimmedSpec, $m) === 1) {
                    $exactVersion = $m[1];
                }

                if ($exactVersion !== null) {
                    $lowerPkg = strtolower($resolvedPkg);
                    foreach ($this->matchAdvisories($lowerPkg, $exactVersion, $advisories) as $adv) {
                        $line = $this->findLine($target, '"' . $pkg . '"', $sectionStart);
                        $displayPkg = strtolower($resolvedPkg) !== strtolower($pkg)
                            ? sprintf('%s (alias for %s)', $pkg, $resolvedPkg)
                            : $pkg;
                        $findings[] = $this->finding(
                            $target,
                            sprintf('package.json pins "%s" to vulnerable version %s (%s: %s).', $displayPkg, $exactVersion, $adv['cve'], $adv['summary']),
                            sprintf('Upgrade "%s" to version %s or newer.', $resolvedPkg, $adv['fixed']),
                            $line,
                            sprintf('"%s": "%s" (%s)', $pkg, $trimmedSpec, $adv['cve']),
                            Severity::tryFrom($adv['severity']) ?? Severity::high(),
                            sprintf('Vulnerable npm dependency "%s" (%s)', $resolvedPkg, $adv['cve']),
                            [
                                'package' => $resolvedPkg,
                                'version' => $exactVersion,
                                'cve' => $adv['cve'],
                                'fixed_version' => $adv['fixed'],
                            ]
                        );
                    }
                }
            }
        }

        return $findings;
    }

    /**
     * @param array<string, mixed> $data
     * @param list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}> $extraAdvisories
     * @return list<Finding>
     */
    private function analyzePackageLockJson(ScanTarget $target, array $data, array $extraAdvisories): array
    {
        $findings = [];
        $advisories = array_merge(self::NPM_ADVISORIES, $extraAdvisories);
        $seenCves = [];
        /** @var array{keys: array<string, int>, resolved: array<string, int>}|null $lineIndex */
        $lineIndex = null;

        // Lockfile v2 / v3 `packages` map
        if (isset($data['packages']) && is_array($data['packages'])) {
            foreach ($data['packages'] as $pkgPath => $meta) {
                if (!is_string($pkgPath) || $pkgPath === '' || !is_array($meta)) {
                    continue;
                }
                if (!empty($meta['link']) || !empty($meta['inBundle'])) {
                    continue;
                }

                // Prefer explicit `$meta['name']` over `$pkgPath` so npm aliases (e.g. "node_modules/my-http": {"name": "axios"}) match real package advisories
                $pkgName = (isset($meta['name']) && is_string($meta['name']) && trim($meta['name']) !== '')
                    ? trim($meta['name'])
                    : $this->extractNpmPackageName($pkgPath);
                if ($pkgName === '') {
                    continue;
                }

                $this->inspectNpmLockEntry($target, $pkgName, $pkgPath, $meta, $advisories, $seenCves, $lineIndex, $findings);
            }

            return $findings;
        }

        // Lockfile v1 recursive `dependencies` tree
        if (isset($data['dependencies']) && is_array($data['dependencies'])) {
            $this->walkNpmV1Dependencies($target, $data['dependencies'], $advisories, $seenCves, $lineIndex, $findings);
        }

        return $findings;
    }

    /**
     * @param array<string, mixed> $dependencies
     * @param list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}> $advisories
     * @param array<string, bool> $seenCves
     * @param array{keys: array<string, int>, resolved: array<string, int>}|null $lineIndex
     * @param list<Finding> $findings
     */
    private function walkNpmV1Dependencies(
        ScanTarget $target,
        array $dependencies,
        array $advisories,
        array &$seenCves,
        ?array &$lineIndex,
        array &$findings
    ): void {
        foreach ($dependencies as $pkgKey => $meta) {
            if (!is_string($pkgKey) || !is_array($meta)) {
                continue;
            }
            $pkgName = (isset($meta['name']) && is_string($meta['name']) && trim($meta['name']) !== '')
                ? trim($meta['name'])
                : $pkgKey;
            $this->inspectNpmLockEntry($target, $pkgName, $pkgKey, $meta, $advisories, $seenCves, $lineIndex, $findings);

            if (isset($meta['dependencies']) && is_array($meta['dependencies'])) {
                $this->walkNpmV1Dependencies($target, $meta['dependencies'], $advisories, $seenCves, $lineIndex, $findings);
            }
        }
    }

    /**
     * @param array<string, mixed> $meta
     * @param list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}> $advisories
     * @param array<string, bool> $seenCves
     * @param array{keys: array<string, int>, resolved: array<string, int>}|null $lineIndex
     * @param list<Finding> $findings
     */
    private function inspectNpmLockEntry(
        ScanTarget $target,
        string $pkgName,
        string $lookupKey,
        array $meta,
        array $advisories,
        array &$seenCves,
        ?array &$lineIndex,
        array &$findings
    ): void {
        $resolved = isset($meta['resolved']) && is_string($meta['resolved']) ? trim($meta['resolved']) : '';
        $integrity = isset($meta['integrity']) && is_string($meta['integrity']) ? trim($meta['integrity']) : '';
        $version = isset($meta['version']) && is_string($meta['version']) ? trim($meta['version']) : '';

        // Handle npm v1 alias version specs like "npm:axios@1.6.0"
        if (str_starts_with(strtolower($version), 'npm:') && preg_match('/^npm:(.+)@([^@]+)$/i', $version, $am) === 1) {
            $pkgName = trim($am[1]);
            $version = trim($am[2]);
        }

        if ($resolved !== '') {
            if ($this->isInsecureHttpUrl($resolved)) {
                $entryLine = $this->resolveNpmLockLine($target, $lineIndex, $lookupKey);
                $line = $this->findUrlNearLine($target, $resolved, $entryLine, 25)
                    ?? ($lineIndex['resolved'][$resolved] ?? null)
                    ?? $entryLine;
                $findings[] = $this->finding(
                    $target,
                    sprintf('package-lock.json resolves "%s" over unencrypted HTTP/Git transport ("%s"), exposing builds to MITM tampering.', $pkgName, $resolved),
                    'Switch to HTTPS registry URLs and regenerate package-lock.json.',
                    $line,
                    $line !== null ? $target->lineAt($line) : $resolved,
                    Severity::high()
                );
            } elseif (str_starts_with(strtolower($resolved), 'https://registry.npmjs.org/') && $integrity === '') {
                $entryLine = $this->resolveNpmLockLine($target, $lineIndex, $lookupKey);
                $line = $this->findUrlNearLine($target, $resolved, $entryLine, 25)
                    ?? ($lineIndex['resolved'][$resolved] ?? null)
                    ?? $entryLine;
                $findings[] = $this->finding(
                    $target,
                    sprintf('package-lock.json entry for "%s" (%s) from registry.npmjs.org is missing an SRI "integrity" hash.', $pkgName, $version !== '' ? $version : 'unknown'),
                    'Regenerate package-lock.json with a modern npm version so every registry artifact includes a SHA-512 integrity hash.',
                    $line,
                    sprintf('"%s": missing integrity', $pkgName),
                    Severity::medium()
                );
            }
        }

        if ($version !== '') {
            $lowerPkg = strtolower($pkgName);
            foreach ($this->matchAdvisories($lowerPkg, $version, $advisories) as $adv) {
                $dedupeKey = $lowerPkg . '@' . $version . '|' . $adv['cve'];
                if (isset($seenCves[$dedupeKey])) {
                    continue;
                }
                $seenCves[$dedupeKey] = true;

                $entryLine = $this->resolveNpmLockLine($target, $lineIndex, $lookupKey);
                $findings[] = $this->finding(
                    $target,
                    sprintf('Locked npm package "%s" version %s is vulnerable to %s: %s.', $pkgName, $version, $adv['cve'], $adv['summary']),
                    sprintf('Upgrade "%s" to version %s or newer and update package-lock.json.', $pkgName, $adv['fixed']),
                    $entryLine,
                    sprintf('"%s": "%s" (%s)', $pkgName, $version, $adv['cve']),
                    Severity::tryFrom($adv['severity']) ?? Severity::high(),
                    sprintf('Vulnerable npm dependency "%s" (%s)', $pkgName, $adv['cve']),
                    [
                        'package' => $pkgName,
                        'version' => $version,
                        'cve' => $adv['cve'],
                        'fixed_version' => $adv['fixed'],
                    ]
                );
            }
        }
    }

    /**
     * @param list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}> $advisories
     * @return list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}>
     */
    private function matchAdvisories(string $lowerPackage, string $rawVersion, array $advisories): array
    {
        $normalized = $this->normalizeVersion($rawVersion);
        if ($normalized === null) {
            return [];
        }

        $matched = [];
        foreach ($advisories as $adv) {
            if (strtolower($adv['package']) !== $lowerPackage) {
                continue;
            }
            if ($adv['min'] !== null && version_compare($normalized, $adv['min'], '<')) {
                continue;
            }
            if ($adv['max_exclusive'] !== null && !version_compare($normalized, $adv['max_exclusive'], '<')) {
                continue;
            }
            if ($adv['max_inclusive'] !== null && !version_compare($normalized, $adv['max_inclusive'], '<=')) {
                continue;
            }
            $matched[] = $adv;
        }

        return $matched;
    }

    private function normalizeVersion(string $version): ?string
    {
        $clean = ltrim(trim($version), 'vV');
        if ($clean === '' || str_starts_with(strtolower($clean), 'dev-') || str_contains(strtolower($clean), '9999999')) {
            return null;
        }
        $plusPos = strpos($clean, '+');
        if ($plusPos !== false) {
            $clean = substr($clean, 0, $plusPos);
        }
        if (preg_match('/^\d+\.\d+/', $clean) !== 1) {
            return null;
        }

        return $clean;
    }

    /**
     * @return array{
     *   composer: list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}>,
     *   npm: list<array{package: string, min: ?string, max_exclusive: ?string, max_inclusive: ?string, cve: string, severity: string, summary: string, fixed: string}>
     * }
     */
    private function loadCustomAdvisories(ScanContext $context): array
    {
        $raw = $this->option($context, 'advisories', []);
        $result = ['composer' => [], 'npm' => []];
        if (!is_array($raw)) {
            return $result;
        }

        foreach ($raw as $item) {
            if (!is_array($item) || !isset($item['package']) || !is_string($item['package'])) {
                continue;
            }
            $pkg = trim($item['package']);
            if ($pkg === '') {
                continue;
            }
            $min = isset($item['min']) && is_string($item['min']) ? ltrim(trim($item['min']), 'vV') : null;
            $maxExcl = null;
            if (isset($item['max_exclusive']) && is_string($item['max_exclusive'])) {
                $maxExcl = ltrim(trim($item['max_exclusive']), 'vV');
            } elseif (isset($item['lt']) && is_string($item['lt'])) {
                $maxExcl = ltrim(trim($item['lt']), 'vV');
            } elseif (isset($item['below']) && is_string($item['below'])) {
                $maxExcl = ltrim(trim($item['below']), 'vV');
            }
            $maxIncl = null;
            if (isset($item['max_inclusive']) && is_string($item['max_inclusive'])) {
                $maxIncl = ltrim(trim($item['max_inclusive']), 'vV');
            } elseif (isset($item['lte']) && is_string($item['lte'])) {
                $maxIncl = ltrim(trim($item['lte']), 'vV');
            }

            if ($maxExcl === null && $maxIncl === null) {
                continue;
            }

            $entry = [
                'package' => $pkg,
                'min' => $min,
                'max_exclusive' => $maxExcl,
                'max_inclusive' => $maxIncl,
                'cve' => isset($item['cve']) && is_string($item['cve']) && $item['cve'] !== '' ? trim($item['cve']) : 'CUSTOM-ADVISORY',
                'severity' => $this->normalizeAdvisorySeverity($item['severity'] ?? null),
                'summary' => isset($item['summary']) && is_string($item['summary']) && $item['summary'] !== '' ? trim($item['summary']) : 'Vulnerable package version matched configured advisory rule',
                'fixed' => isset($item['fixed']) && is_string($item['fixed']) && $item['fixed'] !== '' ? trim($item['fixed']) : ($maxExcl ?? 'latest'),
            ];

            $ecosystem = isset($item['ecosystem']) && is_string($item['ecosystem']) ? strtolower(trim($item['ecosystem'])) : '';
            if ($ecosystem === 'composer') {
                $result['composer'][] = $entry;
            } elseif ($ecosystem === 'npm') {
                $result['npm'][] = $entry;
            } else {
                // Infer by vendor/pkg slash convention when not explicitly set
                if (str_contains($pkg, '/') && !str_starts_with($pkg, '@')) {
                    $result['composer'][] = $entry;
                } else {
                    $result['npm'][] = $entry;
                }
            }
        }

        return $result;
    }

    private function extractNpmPackageName(string $pkgPath): string
    {
        $pos = strrpos($pkgPath, 'node_modules/');
        if ($pos !== false) {
            return substr($pkgPath, $pos + strlen('node_modules/'));
        }

        return trim($pkgPath, '/');
    }

    /**
     * @param array<string|int, mixed> $scripts
     * @return list<array{hook: string, command: string}>
     */
    private function flattenScriptCommands(array $scripts, string $parentHook = ''): array
    {
        $commands = [];
        foreach ($scripts as $key => $value) {
            $hook = is_string($key) ? $key : $parentHook;
            if (is_string($value)) {
                $commands[] = ['hook' => $hook !== '' ? $hook : 'script', 'command' => $value];
            } elseif (is_array($value)) {
                $commands = array_merge($commands, $this->flattenScriptCommands($value, $hook));
            }
        }

        return $commands;
    }

    private function isInsecureHttpUrl(string $url): bool
    {
        $trimmed = trim($url);
        $lower = strtolower($trimmed);
        if (
            !str_starts_with($lower, 'http://')
            && !str_starts_with($lower, 'git+http://')
            && !str_starts_with($lower, 'git://')
        ) {
            return false;
        }

        $parseTarget = str_starts_with($lower, 'git+') ? substr($trimmed, 4) : $trimmed;
        $host = parse_url($parseTarget, PHP_URL_HOST);
        if (!is_string($host) || $host === '') {
            return true;
        }

        $lowerHost = strtolower(trim($host, '[]'));
        if (in_array($lowerHost, ['localhost', '127.0.0.1', '::1'], true) || str_ends_with($lowerHost, '.localhost')) {
            return false;
        }

        return true;
    }

    private function hasRemotePipeShell(string $command): bool
    {
        if (preg_match('/\b(?:bash|sh|zsh)\s+-c\s+["\']?\$\(\s*(?:curl|wget)\b/i', $command) === 1) {
            return true;
        }

        // Split independent command lists (`&&`, `||`, `;`, newline) while preserving single-pipe `|` pipelines
        // so multi-stage pipes like `curl ... | base64 -d | bash` are caught without cross-command FPs.
        $pipelines = preg_split('/(?:&&|\|\||;|\r?\n)/', $command);
        if (!is_array($pipelines)) {
            $pipelines = [$command];
        }

        foreach ($pipelines as $pipeline) {
            $stages = explode('|', $pipeline);
            if (count($stages) < 2) {
                continue;
            }

            $sawRemoteFetch = false;
            foreach ($stages as $stage) {
                $trimmedStage = trim($stage);
                if ($trimmedStage === '') {
                    continue;
                }

                if (!$sawRemoteFetch) {
                    if (preg_match('/\b(?:curl|wget)\b/i', $trimmedStage) === 1) {
                        $sawRemoteFetch = true;
                    }
                    continue;
                }

                // Any downstream shell interpreter stage (including after base64 -d / gunzip / etc.)
                if (preg_match('/^(?:(?:sudo|env)\s+(?:[A-Z_][A-Z0-9_]*=\S+\s+)*)*(?:\/(?:usr\/)?(?:local\/)?bin\/)?(?:sh|bash|zsh|ash|dash|ksh)\b/i', $trimmedStage) === 1) {
                    return true;
                }

                // Downstream scripting interpreter (php/node/python/perl): flag ONLY when executing stdin
                // or inline eval, NOT when running a local script file (e.g. `node -r dotenv/config scripts/gen.js`).
                if (preg_match('/^(?:(?:sudo|env)\s+(?:[A-Z_][A-Z0-9_]*=\S+\s+)*)*(?:\/(?:usr\/)?(?:local\/)?bin\/)?(php|node|python3?|perl)\b(.*)$/i', $trimmedStage, $m) === 1) {
                    $interp = strtolower($m[1]);
                    $afterInterp = trim($m[2]);
                    if ($this->interpreterStageExecutesStdinOrInline($interp, $afterInterp)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Parses arguments after `php` / `node` / `python` / `perl` in a downstream pipe stage.
     * - Treats `-r` as inline eval ONLY for `php` and `perl` (in `node`, `-r <mod>` is `--require`!).
     * - Flags long flags without a local script filename (e.g. `node --input-type=module`).
     * - Exempts local script invocations like `node -r dotenv/config scripts/gen.js` or `node scripts/gen-types.js`.
     */
    private function interpreterStageExecutesStdinOrInline(string $interp, string $afterInterp): bool
    {
        // Strip shell redirections like `2>&1`, `>/dev/null`, `> out.txt`
        $cleaned = (string) preg_replace('/(?:\d?>&?\d+|\d?>>?\s*\S+|<\s*\S+)/', '', $afterInterp);
        $cleaned = trim($cleaned);
        if ($cleaned === '') {
            return true;
        }

        $tokens = $this->tokenizeShellArgs($cleaned);
        if ($tokens === []) {
            return true;
        }

        $isPhp = $interp === 'php';
        $isNode = $interp === 'node';
        $isPython = str_starts_with($interp, 'python');
        $isPerl = $interp === 'perl';

        $count = count($tokens);
        for ($i = 0; $i < $count; $i++) {
            $tok = $tokens[$i];

            if ($tok === '-' || $tok === '--') {
                return true;
            }

            if ($isPhp) {
                if (preg_match('/^-[a-zA-Z]*[rRBE]/', $tok) === 1) {
                    return true;
                }
                if (in_array($tok, ['-f', '--file'], true)) {
                    // Explicit local script file (`php -f script.php`)
                    return !isset($tokens[$i + 1]) || $tokens[$i + 1] === '-';
                }
                if (in_array($tok, ['-c', '-d', '-z', '-n'], true)) {
                    if ($tok !== '-n') {
                        $i++;
                    }
                    continue;
                }
                if (str_starts_with($tok, '-')) {
                    continue;
                }

                // Positional local script file (e.g. `php scripts/parse.php`)
                return false;
            }

            if ($isNode) {
                if (
                    $tok === '-e'
                    || $tok === '--eval'
                    || $tok === '-p'
                    || $tok === '--print'
                    || str_starts_with($tok, '--eval=')
                    || str_starts_with($tok, '--print=')
                    || preg_match('/^-[a-zA-Z]*[ep]/', $tok) === 1
                ) {
                    return true;
                }
                // Options that consume the next token as their value (NOT a script filename!)
                if (in_array($tok, ['-r', '--require', '--import', '--loader', '--experimental-loader', '--input-type', '--conditions', '-C', '--env-file', '--env-file-if-exists', '--max-old-space-size', '--inspect', '--inspect-brk'], true)) {
                    $i++;
                    continue;
                }
                // Any other short or long flag (e.g. `--input-type=module`, `--no-warnings`, `--experimental-strip-types`)
                if (str_starts_with($tok, '-')) {
                    continue;
                }

                // Positional local script file (e.g. `scripts/gen.js`)
                return false;
            }

            if ($isPython) {
                if ($tok === '-c' || preg_match('/^-[a-zA-Z]*c/', $tok) === 1) {
                    return true;
                }
                if ($tok === '-m') {
                    // Running a stdlib/local module such as `python3 -m json.tool`
                    return !isset($tokens[$i + 1]);
                }
                if (in_array($tok, ['-W', '-X', '-Q'], true)) {
                    $i++;
                    continue;
                }
                if (str_starts_with($tok, '-')) {
                    continue;
                }

                return false;
            }

            if ($isPerl) {
                if (preg_match('/^-[a-zA-Z]*[eEr]/', $tok) === 1) {
                    return true;
                }
                if (in_array($tok, ['-I', '-M', '-m', '-x'], true)) {
                    $i++;
                    continue;
                }
                if (str_starts_with($tok, '-')) {
                    continue;
                }

                return false;
            }
        }

        // Only flags remained and no local script file argument -> executes stdin!
        return true;
    }

    /**
     * @return list<string>
     */
    private function tokenizeShellArgs(string $input): array
    {
        $tokens = [];
        if (preg_match_all('/\'[^\']*\'|"[^"]*"|\S+/', $input, $m) > 0) {
            foreach ($m[0] as $t) {
                $tokens[] = $t;
            }
        }

        return $tokens;
    }

    /**
     * @param mixed $raw
     */
    private function normalizeAdvisorySeverity($raw): string
    {
        if (!is_string($raw)) {
            return Severity::HIGH;
        }

        $norm = strtolower(trim($raw));
        if ($norm === 'moderate') {
            return Severity::MEDIUM;
        }
        if (Severity::tryFrom($norm) !== null) {
            return $norm;
        }

        return Severity::HIGH;
    }

    private function hasLiveComposerAudit(ScanTarget $target, ScanContext $context): bool
    {
        $normTarget = ltrim(str_replace('\\', '/', $target->relativePath), './');

        foreach ($context->targetsByPath as $candidate) {
            if (
                $candidate->isComposerAudit()
                || $candidate->type === TargetType::composerAudit()
                || $candidate->type->value === TargetType::COMPOSER_AUDIT
            ) {
                $normCandidate = ltrim(str_replace('\\', '/', $candidate->relativePath), './');
                if ($normCandidate === $normTarget) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Collects metadata about local `"type": "path"` repositories declared in composer.json
     * so monorepo/local packages using `@dev` or `*` constraints are not false-positived.
     *
     * @param array<string, mixed> $data
     * @return array{
     *   exactPackages: array<string, bool>,
     *   pathBasenames: array<string, bool>,
     *   pathTails: list<string>,
     *   hasUnresolvedGlob: bool,
     *   rootVendor: ?string
     * }
     */
    private function collectLocalPathRepositoryInfo(ScanTarget $target, array $data, ScanContext $context): array
    {
        $info = [
            'exactPackages' => [],
            'pathBasenames' => [],
            'pathTails' => [],
            'hasUnresolvedGlob' => false,
            'rootVendor' => null,
        ];

        if (isset($data['name']) && is_string($data['name']) && str_contains($data['name'], '/')) {
            $info['rootVendor'] = strtolower(explode('/', trim($data['name']), 2)[0]);
        }

        if (!isset($data['repositories']) || !is_array($data['repositories'])) {
            return $info;
        }

        $baseDir = $context->rootDir;
        if ($baseDir === null && is_file($target->identifier)) {
            $baseDir = dirname($target->identifier);
        }

        $globPatterns = [];
        foreach ($data['repositories'] as $repoKey => $repo) {
            if (!is_array($repo)) {
                continue;
            }
            $type = isset($repo['type']) && is_string($repo['type']) ? strtolower(trim($repo['type'])) : '';
            if ($type !== 'path') {
                continue;
            }

            if (is_string($repoKey) && trim($repoKey) !== '') {
                $lk = strtolower(trim($repoKey));
                if (str_contains($lk, '/')) {
                    $info['exactPackages'][$lk] = true;
                } else {
                    $info['pathBasenames'][$lk] = true;
                }
            }

            $url = isset($repo['url']) && is_string($repo['url']) ? trim($repo['url']) : '';
            if ($url === '') {
                continue;
            }

            $normUrl = strtolower(trim(str_replace('\\', '/', $url), '/'));
            $normUrl = (string) preg_replace('/^(?:\.\/)+/', '', $normUrl);

            if (str_contains($normUrl, '*')) {
                $globPatterns[] = $url;
            } else {
                $info['pathTails'][] = $normUrl;
                $resolvedExact = false;

                // Resolve exact vendor/package from scanned targets first
                foreach ($context->targetsByPath as $relPath => $otherTarget) {
                    if ($otherTarget === $target) {
                        continue;
                    }
                    $normRel = strtolower(ltrim(str_replace('\\', '/', $relPath), './'));
                    if ($normRel === $normUrl . '/composer.json') {
                        $decodedOther = json_decode($otherTarget->content, true);
                        if (is_array($decodedOther) && isset($decodedOther['name']) && is_string($decodedOther['name']) && trim($decodedOther['name']) !== '') {
                            $info['exactPackages'][strtolower(trim($decodedOther['name']))] = true;
                            $resolvedExact = true;
                            break;
                        }
                    }
                }

                if (!$resolvedExact && $baseDir !== null) {
                    $pkgComposer = rtrim($baseDir, '/\\') . DIRECTORY_SEPARATOR . $url . DIRECTORY_SEPARATOR . 'composer.json';
                    if ($this->registerComposerJsonNameFromFile($pkgComposer, $info['exactPackages'])) {
                        $resolvedExact = true;
                    }
                }

                // Only record basename fallback when exact vendor/package could NOT be read from composer.json
                // (and isLocalPathRepositoryPackage restricts basename matching strictly to rootVendor).
                if (!$resolvedExact) {
                    $base = basename($normUrl);
                    if ($base !== '' && $base !== '.' && $base !== '..') {
                        $info['pathBasenames'][$base] = true;
                    }
                }
            }
        }

        if ($globPatterns !== []) {
            $foundAnyFromGlob = false;

            // Inspect already-collected composer.json targets in ScanContext
            foreach ($context->targetsByPath as $relPath => $otherTarget) {
                if ($otherTarget === $target) {
                    continue;
                }
                $normRel = strtolower(ltrim(str_replace('\\', '/', $relPath), '/'));
                if (!str_ends_with($normRel, '/composer.json')) {
                    continue;
                }
                $pkgDir = substr($normRel, 0, -strlen('/composer.json'));
                foreach ($globPatterns as $pattern) {
                    $normPat = strtolower(trim(str_replace('\\', '/', $pattern), '/'));
                    $normPat = (string) preg_replace('/^(?:\.\/)+/', '', $normPat);
                    if (fnmatch($normPat, $pkgDir)) {
                        $decodedOther = json_decode($otherTarget->content, true);
                        if (is_array($decodedOther) && isset($decodedOther['name']) && is_string($decodedOther['name'])) {
                            $info['exactPackages'][strtolower(trim($decodedOther['name']))] = true;
                            $foundAnyFromGlob = true;
                        }
                    }
                }
            }

            // Also inspect on-disk glob matches when rootDir is available
            if ($baseDir !== null) {
                foreach ($globPatterns as $pattern) {
                    $fullGlob = rtrim($baseDir, '/\\') . DIRECTORY_SEPARATOR . ltrim($pattern, '/\\') . DIRECTORY_SEPARATOR . 'composer.json';
                    $matches = glob($fullGlob);
                    if (is_array($matches)) {
                        foreach ($matches as $filePath) {
                            if ($this->registerComposerJsonNameFromFile($filePath, $info['exactPackages'])) {
                                $foundAnyFromGlob = true;
                            }
                        }
                    }
                }
            }

            if (!$foundAnyFromGlob) {
                $info['hasUnresolvedGlob'] = true;
            }
        }

        return $info;
    }

    /**
     * @param array<string, bool> $exactPackages
     */
    private function registerComposerJsonNameFromFile(string $filePath, array &$exactPackages): bool
    {
        if (!is_file($filePath) || !is_readable($filePath)) {
            return false;
        }
        $raw = @file_get_contents($filePath);
        if (!is_string($raw) || $raw === '') {
            return false;
        }
        $decoded = json_decode($raw, true);
        if (is_array($decoded) && isset($decoded['name']) && is_string($decoded['name']) && trim($decoded['name']) !== '') {
            $exactPackages[strtolower(trim($decoded['name']))] = true;

            return true;
        }

        return false;
    }

    /**
     * @param array{
     *   exactPackages: array<string, bool>,
     *   pathBasenames: array<string, bool>,
     *   pathTails: list<string>,
     *   hasUnresolvedGlob: bool,
     *   rootVendor: ?string
     * } $info
     */
    private function isLocalPathRepositoryPackage(string $pkg, array $info): bool
    {
        $lowerPkg = strtolower(trim($pkg));
        if (isset($info['exactPackages'][$lowerPkg])) {
            return true;
        }

        $parts = explode('/', $lowerPkg, 2);
        $vendor = $parts[0] ?? '';
        $shortName = $parts[1] ?? '';

        // Full vendor/package tail match (e.g. `packages/acme/framework` matches `acme/framework`, NEVER `laravel/framework`)
        foreach ($info['pathTails'] as $tail) {
            if ($tail === $lowerPkg || str_ends_with($tail, '/' . $lowerPkg)) {
                return true;
            }
        }

        // Basename & unresolved-glob fallback ONLY within the root composer.json's own vendor
        // (prevents cross-vendor basename collisions like `packages/framework` exempting `laravel/framework`)
        if ($info['rootVendor'] !== null && $vendor === $info['rootVendor']) {
            if ($shortName !== '' && isset($info['pathBasenames'][$shortName])) {
                return true;
            }
            if ($info['hasUnresolvedGlob']) {
                return true;
            }
        }

        return false;
    }

    /**
     * Lazily builds a single-pass O(M) line index for composer.lock on first finding.
     *
     * @param array{prod: array<string, int>, dev: array<string, int>}|null $lineIndex
     */
    private function resolveComposerLockLine(ScanTarget $target, ?array &$lineIndex, string $lowerPackage, bool $isDev): ?int
    {
        if ($lineIndex === null) {
            $lineIndex = $this->buildComposerLockLineIndex($target);
        }

        $section = $isDev ? 'dev' : 'prod';
        if (isset($lineIndex[$section][$lowerPackage])) {
            return $lineIndex[$section][$lowerPackage];
        }

        $other = $isDev ? 'prod' : 'dev';

        return $lineIndex[$other][$lowerPackage] ?? null;
    }

    /**
     * @return array{prod: array<string, int>, dev: array<string, int>}
     */
    private function buildComposerLockLineIndex(ScanTarget $target): array
    {
        $index = ['prod' => [], 'dev' => []];
        $section = 'prod';

        foreach ($target->lines() as $idx => $line) {
            $lineNum = $idx + 1;
            $hasDevHeader = preg_match('/"packages-dev"\s*:/', $line) === 1;
            $hasProdHeader = preg_match('/"packages"\s*:/', $line) === 1;

            if ($hasDevHeader && !$hasProdHeader) {
                $section = 'dev';
            } elseif ($hasProdHeader && !$hasDevHeader) {
                $section = 'prod';
            }

            if (str_contains($line, '"name"') && preg_match_all('/"name"\s*:\s*"([^"]+)"/i', $line, $matches) > 0) {
                foreach ($matches[1] as $pkgName) {
                    $lower = strtolower(str_replace('\\/', '/', $pkgName));
                    if ($hasDevHeader && $hasProdHeader) {
                        if (!isset($index['prod'][$lower])) {
                            $index['prod'][$lower] = $lineNum;
                        }
                        if (!isset($index['dev'][$lower])) {
                            $index['dev'][$lower] = $lineNum;
                        }
                    } elseif (!isset($index[$section][$lower])) {
                        $index[$section][$lower] = $lineNum;
                    }
                }
            }
        }

        return $index;
    }

    /**
     * Lazily builds a single-pass O(M) line index for package-lock.json on first finding.
     *
     * @param array{keys: array<string, int>, resolved: array<string, int>}|null $lineIndex
     */
    private function resolveNpmLockLine(ScanTarget $target, ?array &$lineIndex, string $lookupKey): ?int
    {
        if ($lineIndex === null) {
            $lineIndex = $this->buildNpmLockLineIndex($target);
        }

        return $lineIndex['keys'][$lookupKey] ?? $this->findLine($target, '"' . $lookupKey . '"');
    }

    /**
     * @return array{keys: array<string, int>, resolved: array<string, int>}
     */
    private function buildNpmLockLineIndex(ScanTarget $target): array
    {
        $keys = [];
        $resolved = [];

        foreach ($target->lines() as $idx => $line) {
            $lineNum = $idx + 1;
            if (preg_match_all('/"([^"]+)"\s*:\s*(?:\{|$)/', $line, $km) > 0) {
                foreach ($km[1] as $rawKey) {
                    $k = str_replace('\\/', '/', $rawKey);
                    if (!isset($keys[$k])) {
                        $keys[$k] = $lineNum;
                    }
                }
            }
            if (str_contains($line, '"resolved"') && preg_match('/"resolved"\s*:\s*"([^"]+)"/', $line, $rm) === 1) {
                $url = str_replace('\\/', '/', $rm[1]);
                if (!isset($resolved[$url])) {
                    $resolved[$url] = $lineNum;
                }
            }
        }

        return ['keys' => $keys, 'resolved' => $resolved];
    }

    /**
     * Bounded O(1) scan near an already-resolved package line to pinpoint the exact URL line.
     */
    private function findUrlNearLine(ScanTarget $target, string $url, ?int $startLine, int $maxSpan): ?int
    {
        if ($url === '' || $startLine === null) {
            return null;
        }
        $lines = $target->lines();
        $total = count($lines);
        $escapedUrl = str_replace('/', '\\/', $url);
        $end = min($total, $startLine - 1 + $maxSpan);

        for ($i = max(0, $startLine - 1); $i < $end; $i++) {
            if (str_contains($lines[$i], $url) || str_contains($lines[$i], $escapedUrl)) {
                return $i + 1;
            }
        }

        return null;
    }

    private function findLine(ScanTarget $target, string $needle, int $startLine = 1): ?int
    {
        if ($needle === '') {
            return null;
        }
        $lines = $target->lines();
        $total = count($lines);
        for ($i = max(0, $startLine - 1); $i < $total; $i++) {
            if (str_contains($lines[$i], $needle)) {
                return $i + 1;
            }
        }

        return null;
    }
}
