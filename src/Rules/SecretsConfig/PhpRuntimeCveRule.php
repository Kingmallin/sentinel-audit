<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\SecretsConfig;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\BinaryOp;
use PhpParser\Node\Expr\BinaryOp\Coalesce;
use PhpParser\Node\Expr\BinaryOp\Concat;
use PhpParser\Node\Expr\BinaryOp\Greater;
use PhpParser\Node\Expr\BinaryOp\GreaterOrEqual;
use PhpParser\Node\Expr\BinaryOp\Smaller;
use PhpParser\Node\Expr\BinaryOp\SmallerOrEqual;
use PhpParser\Node\Expr\CallLike;
use PhpParser\Node\Expr\Cast;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\New_;
use PhpParser\Node\Expr\NullsafeMethodCall;
use PhpParser\Node\Expr\PropertyFetch;
use PhpParser\Node\Expr\Ternary;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Name\FullyQualified;
use PhpParser\Node\Scalar\InterpolatedString;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\Do_;
use PhpParser\Node\Stmt\Function_;
use PhpParser\Node\Stmt\GroupUse;
use PhpParser\Node\Stmt\Use_;
use PhpParser\Node\Stmt\While_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Parsers\PhpTaintAnalyzer;
use SentinelAudit\Parsers\TaintState;

/**
 * Checks PHP runtime versions, Dockerfiles, Compose/CI workflows, composer.json platform pins,
 * live HTTP X-Powered-By/Server headers, Nginx/PHP INI configs, and php://input code patterns
 * against critical PHP CVEs — including the October & November 2026 RCE & smuggling waves
 * (PHP2Shell: CVE-2026-109618/109619; phpAfterShell & FPM/UAF wave: CVE-2026-126714,
 * CVE-2026-129289, CVE-2026-115560, CVE-2026-129474, CVE-2026-129182, CVE-2026-129291,
 * CVE-2026-129496, CVE-2026-129538) as well as EOL branches (< 8.2) and CVE-2024-4577.
 */
final class PhpRuntimeCveRule extends AbstractRule
{
    private ?ScanContext $lastLiveHeaderContext = null;

    /** @var array<string, bool> Origin+version dedup keys for live HTTP headers within a ScanContext */
    private array $seenLiveHeaderVersions = [];

    /**
     * Minimum patched version per active PHP minor branch (as of the Dec 17, 2026 security release).
     * Users can override or bump these in sentinel.json under rules.PHP_RUNTIME_CVE.options.min_versions
     * as new security releases are published.
     *
     * @var array<string, string>
     */
    private const DEFAULT_MIN_SAFE_VERSIONS = [
        '8.2' => '8.2.37',
        '8.3' => '8.3.38',
        '8.4' => '8.4.29',
        '8.5' => '8.5.14',
        '8.6' => '8.6.1',
    ];

    /**
     * Structured PHP core CVE waves with per-branch first-fixed versions.
     *
     * @var list<array{
     *   id: string,
     *   name: string,
     *   cves: list<string>,
     *   severity: string,
     *   summary: string,
     *   fixed: array<string, string>
     * }>
     */
    private const ADVISORY_WAVES = [
        [
            'id' => 'dec-2026-wave',
            'name' => 'December 17, 2026 Critical PHP Security Release (mod_php / OPcache JIT / mysqlnd / escapeshell Wave)',
            'cves' => [
                'CVE-2026-151113',
                'CVE-2026-150630',
                'CVE-2026-150691',
                'CVE-2026-151070',
                'CVE-2026-128988',
                'CVE-2026-150185',
                'CVE-2026-150739',
                'CVE-2026-150387',
            ],
            'severity' => Severity::CRITICAL,
            'summary' => '15 vulnerabilities (5 Critical, CVSS 9.2–9.3): Apache mod_php UAF & virtual()/SSI memory corruption, OPcache JIT corruption, mysqlnd gb18030 SQLi escaping bypass, legacy charset shell-escaping bypass, and DateTimeZone::getTransitions() DoS.',
            'fixed' => [
                '8.2' => '8.2.37',
                '8.3' => '8.3.38',
                '8.4' => '8.4.29',
                '8.5' => '8.5.14',
                '8.6' => '8.6.1',
            ],
        ],
        [
            'id' => 'nov-2026-rce-smuggling',
            'name' => 'November 2026 Critical PHP Security Release (phpAfterShell & FPM/UAF Wave)',
            'cves' => [
                'CVE-2026-126714',
                'CVE-2026-129289',
                'CVE-2026-115560',
                'CVE-2026-129474',
                'CVE-2026-129182',
                'CVE-2026-129291',
                'CVE-2026-129496',
                'CVE-2026-129538',
            ],
            'severity' => Severity::CRITICAL,
            'summary' => 'File-session partial overwrite RCE (phpAfterShell), PHP-FPM FastCGI request smuggling, magic-method & shutdown UAF RCE, and php-cgi OOB R/W (CVSS 9.2).',
            'fixed' => [
                '8.2' => '8.2.36',
                '8.3' => '8.3.37',
                '8.4' => '8.4.28',
                '8.5' => '8.5.13',
                '8.6' => '8.6.0',
            ],
        ],
        [
            'id' => 'oct-2026-php2shell',
            'name' => 'October 2026 Emergency RCE Release (PHP2Shell — CISA KEV)',
            'cves' => ['CVE-2026-109618', 'CVE-2026-109619'],
            'severity' => Severity::CRITICAL,
            'summary' => 'Actively exploited unauthenticated RCE via OOM longjmp() memory corruption and stale internal request state UAF (CVSS 9.2).',
            'fixed' => [
                '8.2' => '8.2.35',
                '8.3' => '8.3.36',
                '8.4' => '8.4.27',
                '8.5' => '8.5.12',
            ],
        ],
        [
            'id' => 'sep-2026-wave',
            'name' => 'September 2026 PHP Security Release',
            'cves' => ['CVE-2025-14181', 'CVE-2026-91765', 'CVE-2026-91766', 'CVE-2026-91767', 'CVE-2026-91768', 'CVE-2026-91769'],
            'severity' => Severity::HIGH,
            'summary' => 'HTTP redirect credential leak, TLS name verification bypass, FPM IPv6 ACL bypass, and SOAP crashes.',
            'fixed' => [
                '8.2' => '8.2.34',
                '8.3' => '8.3.35',
                '8.4' => '8.4.26',
                '8.5' => '8.5.11',
            ],
        ],
        [
            'id' => 'jun-2024-cgi-rce',
            'name' => 'PHP-CGI Argument Injection RCE (Windows)',
            'cves' => ['CVE-2024-4577'],
            'severity' => Severity::CRITICAL,
            'summary' => 'Unauthenticated PHP-CGI argument injection leading to RCE on Windows locales.',
            'fixed' => [
                '8.1' => '8.1.29',
                '8.2' => '8.2.20',
                '8.3' => '8.3.8',
            ],
        ],
    ];

    public function id(): string
    {
        return 'PHP_RUNTIME_CVE';
    }

    public function title(): string
    {
        return 'Vulnerable PHP runtime version or CVE-enabling server/code configuration';
    }

    public function description(): string
    {
        return 'Checks PHP runtime versions (local PHP, Laravel runtime, Dockerfiles, CI/Compose YAML, composer.json platform pins, live HTTP headers) and exploit-enabling configs/code (Nginx fastcgi_keep_conn, Apache ErrorDocument, cgi.fix_pathinfo, OPcache JIT, mysqlnd gb18030, virtual(), DateTimeZone::getTransitions(), mail() additional_params, partial php://input reads) against critical PHP CVEs — including PHP2Shell (CVE-2026-109618/109619), Nov 2026 phpAfterShell/FPM wave (CVE-2026-126714/129289), and the Dec 17, 2026 critical release (CVE-2026-151113/150630/150691/151070/128988/150739; patched in 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1).';
    }

    public function category(): Category
    {
        return Category::secretsConfig();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::critical();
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
        if ($target->isPhpRuntime() || $target->isLaravelRuntime() || $target->isLive()) {
            return true;
        }

        if (in_array($target->language, ['dockerfile', 'conf', 'ini', 'yaml', 'php'], true)) {
            return true;
        }

        $base = strtolower(basename(str_replace('\\', '/', $target->relativePath)));

        return in_array($base, ['composer.json', 'php.ini', '.user.ini', '.htaccess', '.php-version', '.tool-versions'], true);
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $minVersions = $this->resolvedMinVersions($context);

        if ($target->isPhpRuntime() || $target->isLaravelRuntime()) {
            return $this->analyzeRuntimeMetadata($target, $minVersions);
        }

        if ($target->isLive()) {
            return $this->analyzeLiveHeaders($target, $minVersions, $context);
        }

        $base = strtolower(basename(str_replace('\\', '/', $target->relativePath)));

        if ($target->language === 'dockerfile') {
            return $this->analyzeDockerfile($target, $minVersions);
        }

        if ($target->language === 'yaml') {
            return $this->analyzeYaml($target, $minVersions);
        }

        if ($base === 'composer.json') {
            return $this->analyzeComposerJson($target, $minVersions);
        }

        if ($base === '.php-version' || $base === '.tool-versions') {
            return $this->analyzeVersionPinFile($target, $minVersions);
        }

        if ($target->language === 'conf' || $base === '.htaccess') {
            return $this->analyzeServerConf($target);
        }

        if ($target->language === 'ini' || $base === 'php.ini' || $base === '.user.ini') {
            return $this->analyzePhpIni($target);
        }

        if ($target->language === 'php') {
            return array_merge(
                $this->analyzePhpInputPartialRead($target, $context),
                $this->analyzePhpDec2026CodePatterns($target, $context)
            );
        }

        return [];
    }

    /**
     * @param array<string, string> $minVersions
     * @return list<Finding>
     */
    private function analyzeRuntimeMetadata(ScanTarget $target, array $minVersions): array
    {
        $php = $target->metadata['php'] ?? null;
        if (!is_array($php)) {
            return [];
        }

        $findings = [];
        $version = is_string($php['version'] ?? null) ? trim($php['version']) : '';
        $sapi = is_string($php['sapi'] ?? null) ? strtolower($php['sapi']) : '';
        $ini = is_array($php['ini'] ?? null) ? $php['ini'] : [];
        $source = is_string($php['source'] ?? null) && trim($php['source']) !== '' ? trim($php['source']) : null;

        $versionFindings = [];
        if ($version !== '') {
            if ($source === 'cli:--php-version') {
                $sourceLabel = sprintf('Target PHP runtime (--php-version: %s)', $version);
                $snippet = sprintf('--php-version=%s', $version);
            } elseif ($source === 'config:target_php_version') {
                $sourceLabel = sprintf('Target PHP runtime (target_php_version: %s)', $version);
                $snippet = sprintf('target_php_version=%s', $version);
            } elseif ($source !== null) {
                $sourceLabel = sprintf('Target PHP runtime (%s: %s)', $source, $version);
                $snippet = sprintf('PHP %s (%s)', $version, $source);
            } else {
                $sourceLabel = sprintf('Active PHP runtime (%s)', $sapi !== '' ? $sapi : 'php');
                $snippet = sprintf('PHP %s (%s)', $version, $sapi !== '' ? $sapi : 'cli');
            }

            $versionFindings = $this->evaluatePhpVersion(
                $version,
                $sourceLabel,
                $target,
                null,
                $snippet,
                $minVersions
            );
            $findings = array_merge($findings, $versionFindings);
        }

        $isUnpatched = $versionFindings !== [];

        // Flag cgi.fix_pathinfo=1 on CGI SAPIs (CVE-2026-129538)
        if (str_contains($sapi, 'cgi') && $this->isIniTruthy((string) ($ini['cgi.fix_pathinfo'] ?? ''))) {
            $findings[] = $this->finding(
                $target,
                'Active PHP-CGI runtime has cgi.fix_pathinfo=1 enabled, exposing CVE-2026-129538 (php-cgi out-of-bounds read/write) and pathinfo script-execution flaws.',
                'Set `cgi.fix_pathinfo = 0` in php.ini and upgrade PHP to >= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                null,
                'cgi.fix_pathinfo=1 (SAPI: ' . $sapi . ')',
                Severity::high(),
                null,
                ['cves' => ['CVE-2026-129538']],
            );
        }

        // Only flag session.upload_progress.enabled on an unpatched runtime (where it acts as an active CVE-2026-109619/115560 trigger)
        if ($isUnpatched && $this->isIniTruthy((string) ($ini['session.upload_progress.enabled'] ?? ''))) {
            $findings[] = $this->finding(
                $target,
                sprintf('Unpatched PHP %s has session.upload_progress.enabled=On, leaving an active attack vector for CVE-2026-109619 (PHP2Shell) and CVE-2026-115560.', $version),
                'Upgrade PHP immediately and set `session.upload_progress.enabled = 0` in php.ini as defense-in-depth.',
                null,
                'session.upload_progress.enabled=1',
                Severity::high(),
                null,
                ['cves' => ['CVE-2026-109619', 'CVE-2026-115560']],
            );
        }

        // Flag active OPcache JIT on an unpatched runtime (CVE-2026-150691; requires both active jit mode and non-zero jit_buffer_size)
        $jitMode = trim((string) ($ini['opcache.jit'] ?? ''));
        $jitBuffer = trim((string) ($ini['opcache.jit_buffer_size'] ?? ''));
        if ($isUnpatched && $this->isActiveOpcacheJitMode($jitMode) && $this->isNonZeroByteSize($jitBuffer)) {
            $findings[] = $this->finding(
                $target,
                sprintf('Unpatched PHP %s has OPcache JIT active (opcache.jit=%s, opcache.jit_buffer_size=%s), exposing CVE-2026-150691 (OPcache JIT memory corruption on interrupted compilation).', $version, $jitMode, $jitBuffer),
                'Upgrade PHP to >= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1 (or set `opcache.jit = disable` / `opcache.jit_buffer_size = 0` until patched).',
                null,
                sprintf('opcache.jit=%s; opcache.jit_buffer_size=%s', $jitMode, $jitBuffer),
                Severity::high(),
                null,
                ['cves' => ['CVE-2026-150691']],
            );
        }

        return $findings;
    }

    /**
     * @param array<string, string> $minVersions
     * @return list<Finding>
     */
    private function analyzeLiveHeaders(ScanTarget $target, array $minVersions, ScanContext $context): array
    {
        $headers = $target->metadata['headers'] ?? [];
        if (!is_array($headers)) {
            return [];
        }

        if ($this->lastLiveHeaderContext !== $context) {
            $this->lastLiveHeaderContext = $context;
            $this->seenLiveHeaderVersions = [];
        }

        $url = (string) ($target->metadata['final_url'] ?? $target->metadata['url'] ?? $target->identifier);
        $origin = '';
        $parsedUrl = parse_url($url);
        if (is_array($parsedUrl) && isset($parsedUrl['scheme'], $parsedUrl['host'])) {
            $origin = strtolower($parsedUrl['scheme'] . '://' . $parsedUrl['host'])
                . (isset($parsedUrl['port']) ? ':' . (int) $parsedUrl['port'] : '');
        }

        $findings = [];
        $checked = [];
        foreach (['x-powered-by', 'server'] as $hdrName) {
            $rawValues = $headers[$hdrName] ?? [];
            $values = is_array($rawValues) ? $rawValues : [$rawValues];
            foreach ($values as $val) {
                $valStr = (string) $val;
                if (preg_match('/\bPHP\/(\d+\.\d+(?:\.\d+)?)/i', $valStr, $m) === 1) {
                    $ver = $m[1];
                    $dedupKey = ($origin !== '' ? $origin : $url) . '|' . $ver;
                    if (isset($checked[$ver]) || isset($this->seenLiveHeaderVersions[$dedupKey])) {
                        continue;
                    }
                    $checked[$ver] = true;
                    $this->seenLiveHeaderVersions[$dedupKey] = true;
                    $findings = array_merge($findings, $this->evaluatePhpVersion(
                        $ver,
                        sprintf('Live HTTP %s header', $hdrName),
                        $target,
                        null,
                        sprintf('%s: %s', $hdrName, $valStr),
                        $minVersions,
                    ));
                }
            }
        }

        return $findings;
    }

    /**
     * @param array<string, string> $minVersions
     * @return list<Finding>
     */
    private function analyzeDockerfile(ScanTarget $target, array $minVersions): array
    {
        $findings = [];
        foreach ($target->lines() as $idx => $lineText) {
            $trimmed = trim($lineText);
            if ($trimmed === '' || str_starts_with($trimmed, '#')) {
                continue;
            }
            if (preg_match('/^FROM\s+(?:--platform=\S+\s+)?(\S+)/i', $trimmed, $m) !== 1) {
                continue;
            }
            $image = $m[1];
            $ver = $this->extractPhpVersionFromDockerImage($image);
            if ($ver === null) {
                continue;
            }
            $findings = array_merge($findings, $this->evaluatePhpVersion(
                $ver,
                sprintf('Dockerfile base image "%s"', $image),
                $target,
                $idx + 1,
                $trimmed,
                $minVersions,
            ));
        }

        return $findings;
    }

    /**
     * @param array<string, string> $minVersions
     * @return list<Finding>
     */
    private function analyzeYaml(ScanTarget $target, array $minVersions): array
    {
        $findings = [];
        foreach ($target->lines() as $idx => $lineText) {
            $trimmed = trim($lineText);
            if ($trimmed === '' || str_starts_with($trimmed, '#')) {
                continue;
            }

            // Docker Compose image: php:8.3.20-fpm / serversideup/php:8.2.34-fpm
            if (preg_match('/^\s*image\s*:\s*[\'"]?([^\s\'"]+)[\'"]?/i', $lineText, $m) === 1) {
                $ver = $this->extractPhpVersionFromDockerImage($m[1]);
                if ($ver !== null) {
                    $findings = array_merge($findings, $this->evaluatePhpVersion(
                        $ver,
                        sprintf('Container image "%s"', $m[1]),
                        $target,
                        $idx + 1,
                        $trimmed,
                        $minVersions,
                    ));
                }
                continue;
            }

            // GitHub Actions / CI php-version: '8.3.20' or EOL '8.1'
            if (preg_match('/^\s*php-version\s*:\s*[\'"]?(\d+\.\d+(?:\.\d+)?)[\'"]?/i', $lineText, $m) === 1) {
                $findings = array_merge($findings, $this->evaluatePhpVersion(
                    $m[1],
                    'CI workflow php-version',
                    $target,
                    $idx + 1,
                    $trimmed,
                    $minVersions,
                ));
            }
        }

        return $findings;
    }

    /**
     * @param array<string, string> $minVersions
     * @return list<Finding>
     */
    private function analyzeComposerJson(ScanTarget $target, array $minVersions): array
    {
        $decoded = json_decode($target->content, true);
        if (!is_array($decoded)) {
            return [];
        }

        $findings = [];

        // 1. Pinned platform PHP version: config.platform.php = "8.3.20"
        $platformPhp = $decoded['config']['platform']['php'] ?? null;
        if (is_string($platformPhp) && preg_match('/^(\d+\.\d+(?:\.\d+)?)/', trim($platformPhp), $m) === 1) {
            $line = $this->findComposerPhpLine($target, 'platform', trim($platformPhp));
            $findings = array_merge($findings, $this->evaluatePhpVersion(
                $m[1],
                'composer.json config.platform.php',
                $target,
                $line,
                $line !== null ? $target->lineAt($line) : '"php": "' . $platformPhp . '"',
                $minVersions,
            ));
        }

        // 2. require.php pinned to an exact vulnerable version ("8.3.20") OR EOL-locked (< 8.2, never open floors like >=7.4 / ^8.0 / ^8.1)
        $requirePhp = $decoded['require']['php'] ?? null;
        if (is_string($requirePhp)) {
            $constraint = trim($requirePhp);
            $line = $this->findComposerPhpLine($target, 'require', $constraint);

            // Exact pin: "8.3.20", "=8.3.20", "7.4.33", "8.1.25"
            if (preg_match('/^={0,2}(\d+\.\d+\.\d+)$/', $constraint, $exact) === 1) {
                $findings = array_merge($findings, $this->evaluatePhpVersion(
                    $exact[1],
                    'composer.json require.php exact pin',
                    $target,
                    $line,
                    $line !== null ? $target->lineAt($line) : '"php": "' . $constraint . '"',
                    $minVersions,
                ));
            } else {
                $eolVer = $this->extractEolLockedVersion($constraint);
                if ($eolVer !== null) {
                    $findings = array_merge($findings, $this->evaluatePhpVersion(
                        $eolVer,
                        sprintf('composer.json require.php ("%s")', $constraint),
                        $target,
                        $line,
                        $line !== null ? $target->lineAt($line) : '"php": "' . $constraint . '"',
                        $minVersions,
                    ));
                }
            }
        }

        return $findings;
    }

    /**
     * @param array<string, string> $minVersions
     * @return list<Finding>
     */
    private function analyzeVersionPinFile(ScanTarget $target, array $minVersions): array
    {
        $findings = [];
        $base = strtolower(basename(str_replace('\\', '/', $target->relativePath)));
        foreach ($target->lines() as $idx => $lineText) {
            $trimmed = trim($lineText);
            if ($trimmed === '' || str_starts_with($trimmed, '#')) {
                continue;
            }
            if ($base === '.php-version' && preg_match('/^(\d+\.\d+(?:\.\d+)?)/', $trimmed, $m) === 1) {
                $findings = array_merge($findings, $this->evaluatePhpVersion(
                    $m[1],
                    '.php-version',
                    $target,
                    $idx + 1,
                    $trimmed,
                    $minVersions,
                ));
            } elseif ($base === '.tool-versions' && preg_match('/^php\s+(\d+\.\d+(?:\.\d+)?)/i', $trimmed, $m) === 1) {
                $findings = array_merge($findings, $this->evaluatePhpVersion(
                    $m[1],
                    '.tool-versions',
                    $target,
                    $idx + 1,
                    $trimmed,
                    $minVersions,
                ));
            }
        }

        return $findings;
    }

    /**
     * Audits Nginx / FastCGI / web server .conf files for CVE-2026-129289 enabling directives.
     *
     * @return list<Finding>
     */
    private function analyzeServerConf(ScanTarget $target): array
    {
        $findings = [];
        $usesPhpFpm = stripos($target->content, 'proxy:fcgi://') !== false
            || stripos($target->content, 'fcgi://') !== false;

        foreach ($target->lines() as $idx => $lineText) {
            $trimmed = trim($lineText);
            if ($trimmed === '' || str_starts_with($trimmed, '#')) {
                continue;
            }

            if (preg_match('/\bfastcgi_keep_conn\s+on\b/i', $trimmed) === 1) {
                $findings[] = $this->finding(
                    $target,
                    'Nginx directive `fastcgi_keep_conn on;` keeps persistent PHP-FPM connections open, which is the primary prerequisite for CVE-2026-129289 (PHP-FPM FastCGI request smuggling, CVSS 9.2) on unpatched PHP (< 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13).',
                    'Set `fastcgi_keep_conn off;` in Nginx and upgrade PHP-FPM to >= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                    $idx + 1,
                    $trimmed,
                    Severity::high(),
                    null,
                    ['cves' => ['CVE-2026-129289']]
                );
            }

            if (!$usesPhpFpm && preg_match('/^\s*ErrorDocument\s+[45]\d\d\s+[\'"]?\/[^\s\'"]*\.php\b/i', $trimmed) === 1) {
                $findings[] = $this->finding(
                    $target,
                    'Apache `ErrorDocument 4xx/5xx` routes internal error redirects to a PHP script — the primary trigger for CVE-2026-151113 (Apache mod_php internal-redirect use-after-free, CVSS 9.2) on unpatched PHP (< 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1).',
                    'Upgrade PHP to >= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1 (or switch from mod_php to PHP-FPM and serve static HTML error documents).',
                    $idx + 1,
                    $trimmed,
                    Severity::high(),
                    null,
                    ['cves' => ['CVE-2026-151113']]
                );
            }
        }

        return $findings;
    }

    /**
     * Audits php.ini / .user.ini / *.ini for CVE-enabling PHP settings.
     *
     * @return list<Finding>
     */
    private function analyzePhpIni(ScanTarget $target): array
    {
        $findings = [];
        $jitBufferRaw = '';
        $jitBufferLine = null;
        $jitBufferSnippet = '';
        $jitModeRaw = null;
        $jitModeLine = null;
        $jitModeSnippet = '';

        foreach ($target->lines() as $idx => $lineText) {
            $trimmed = trim($lineText);
            if ($trimmed === '' || str_starts_with($trimmed, ';') || str_starts_with($trimmed, '#')) {
                continue;
            }
            if (preg_match('/^opcache\.jit_buffer_size\s*=\s*[\'"]?([^\s;#\'"]+)/i', $trimmed, $bm) === 1) {
                $jitBufferRaw = $bm[1];
                $jitBufferLine = $idx + 1;
                $jitBufferSnippet = $trimmed;
            }
            if (preg_match('/^opcache\.jit\s*=\s*[\'"]?([^\s;#\'"]+)/i', $trimmed, $jm) === 1) {
                $jitModeRaw = $jm[1];
                $jitModeLine = $idx + 1;
                $jitModeSnippet = $trimmed;
            }
        }
        $hasNonZeroJitBuffer = $this->isNonZeroByteSize($jitBufferRaw);

        foreach ($target->lines() as $idx => $lineText) {
            $trimmed = trim($lineText);
            if ($trimmed === '' || str_starts_with($trimmed, ';') || str_starts_with($trimmed, '#')) {
                continue;
            }

            if (preg_match('/^cgi\.fix_pathinfo\s*=\s*(1|on|true)\b/i', $trimmed) === 1) {
                $findings[] = $this->finding(
                    $target,
                    'PHP INI explicitly enables `cgi.fix_pathinfo=1`, exposing CVE-2026-129538 (php-cgi out-of-bounds read/write) and pathinfo script-execution vulnerabilities.',
                    'Set `cgi.fix_pathinfo = 0` and ensure PHP is upgraded to >= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                    $idx + 1,
                    $trimmed,
                    Severity::high(),
                    null,
                    ['cves' => ['CVE-2026-129538']]
                );
            }

            if (preg_match('/^session\.upload_progress\.enabled\s*=\s*(1|on|true)\b/i', $trimmed) === 1) {
                $findings[] = $this->finding(
                    $target,
                    'PHP INI explicitly enables `session.upload_progress.enabled=On`, which expands the attack surface for CVE-2026-109619 (PHP2Shell) and CVE-2026-115560 (session serializer mismatch).',
                    'Set `session.upload_progress.enabled = 0` unless upload progress tracking is strictly required, and upgrade PHP to >= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                    $idx + 1,
                    $trimmed,
                    Severity::medium(),
                    null,
                    ['cves' => ['CVE-2026-109619', 'CVE-2026-115560']]
                );
            }
        }

        // Flag non-zero `opcache.jit_buffer_size` whenever `opcache.jit` is active OR unset / not explicitly disabled
        // (PHP 8.2/8.3 default `opcache.jit` to `tracing`, so setting `opcache.jit_buffer_size` alone enables JIT).
        if ($hasNonZeroJitBuffer) {
            $jitExplicitlyDisabled = $jitModeRaw !== null && $this->isDisabledOpcacheJitMode($jitModeRaw);
            if (!$jitExplicitlyDisabled) {
                $useModeLine = $jitModeRaw !== null && $this->isActiveOpcacheJitMode($jitModeRaw) && $jitModeLine !== null;
                $reportLine = $useModeLine ? $jitModeLine : $jitBufferLine;
                $reportSnippet = $useModeLine ? $jitModeSnippet : $jitBufferSnippet;
                $detail = $jitModeRaw === null
                    ? 'PHP INI allocates a non-zero `opcache.jit_buffer_size` without explicitly disabling `opcache.jit` (PHP 8.2/8.3 default `opcache.jit` to `tracing`), activating OPcache JIT and exposing CVE-2026-150691 (OPcache JIT memory corruption on interrupted compilation, CVSS Critical) on PHP < 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.'
                    : 'PHP INI enables OPcache JIT (`opcache.jit`) with a non-zero `opcache.jit_buffer_size`, which is the prerequisite for CVE-2026-150691 (OPcache JIT memory corruption on interrupted compilation, CVSS Critical) on PHP < 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.';

                $findings[] = $this->finding(
                    $target,
                    $detail,
                    'Ensure PHP is upgraded to >= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1 before enabling OPcache JIT (or set `opcache.jit = disable` / `opcache.jit_buffer_size = 0` until patched).',
                    $reportLine,
                    $reportSnippet,
                    Severity::medium(),
                    null,
                    ['cves' => ['CVE-2026-150691']]
                );
            }
        }

        return $findings;
    }

    /**
     * Detects partial reads on fopen('php://input', ...) without draining the stream — the exact
     * application trigger for CVE-2026-129289 (PHP-FPM FastCGI request smuggling).
     *
     * @return list<Finding>
     */
    private function analyzePhpInputPartialRead(ScanTarget $target, ScanContext $context): array
    {
        if (stripos($target->content, 'php://input') === false) {
            return [];
        }

        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $finder = new NodeFinder();
        $findings = [];

        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $stmts = $scope['stmts'];
            $inputHandles = [];

            foreach ($finder->findInstanceOf($stmts, Node\Expr\Assign::class) as $assign) {
                if (
                    $assign->var instanceof Variable && is_string($assign->var->name)
                    && $assign->expr instanceof FuncCall
                    && $assign->expr->name instanceof Name
                    && strtolower($assign->expr->name->toString()) === 'fopen'
                ) {
                    $args = $this->safeArgs($assign->expr);
                    if (isset($args[0]) && $args[0]->value instanceof String_ && strtolower($args[0]->value->value) === 'php://input') {
                        $inputHandles[$assign->var->name] = $assign->getStartLine();
                    }
                }
            }

            if ($inputHandles === []) {
                continue;
            }

            // Treat fread/fgets/fgetc inside a While_ or Do_ condition or body as draining the stream
            $drainedHandles = [];
            $loops = $finder->find($stmts, static fn (Node $n): bool => $n instanceof While_ || $n instanceof Do_);
            foreach ($loops as $loop) {
                foreach ($finder->findInstanceOf([$loop], FuncCall::class) as $loopCall) {
                    if (!$loopCall->name instanceof Name) {
                        continue;
                    }
                    $loopFn = strtolower($loopCall->name->toString());
                    if (!in_array($loopFn, ['fread', 'fgets', 'fgetc'], true)) {
                        continue;
                    }
                    $loopArgs = $this->safeArgs($loopCall);
                    if (isset($loopArgs[0]) && $loopArgs[0]->value instanceof Variable && is_string($loopArgs[0]->value->name)) {
                        $hName = $loopArgs[0]->value->name;
                        if (isset($inputHandles[$hName])) {
                            $drainedHandles[$hName] = true;
                        }
                    }
                }
            }

            // Check if the scope drains the handle completely (feof / stream_get_contents / stream_copy_to_stream / loop read)
            $partialReadByHandle = [];
            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                if (!$call->name instanceof Name) {
                    continue;
                }
                $fn = strtolower($call->name->toString());
                $args = $this->safeArgs($call);
                if ($args === [] || !$args[0]->value instanceof Variable || !is_string($args[0]->value->name)) {
                    continue;
                }
                $varName = $args[0]->value->name;
                if (!isset($inputHandles[$varName])) {
                    continue;
                }

                if (in_array($fn, ['feof', 'stream_get_contents', 'stream_copy_to_stream'], true)) {
                    $drainedHandles[$varName] = true;
                } elseif (in_array($fn, ['fread', 'fgets', 'fgetc'], true)) {
                    if (!isset($partialReadByHandle[$varName])) {
                        $partialReadByHandle[$varName] = $call->getStartLine();
                    }
                }
            }

            foreach ($partialReadByHandle as $varName => $partialReadLine) {
                if (isset($drainedHandles[$varName])) {
                    continue;
                }
                $findings[] = $this->finding(
                    $target,
                    'Code opens `php://input` with fopen() and performs a partial read (fread/fgets) without draining to EOF — the application trigger for CVE-2026-129289 (PHP-FPM FastCGI request smuggling on PHP < 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13 with persistent FastCGI connections).',
                    'Read the full request body (`file_get_contents("php://input")` or drain with `while (!feof($h)) { fread($h, 8192); }`), disable `fastcgi_keep_conn`, and upgrade PHP to >= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                    $partialReadLine,
                    $target->lineAt($partialReadLine),
                    Severity::high(),
                    null,
                    ['cves' => ['CVE-2026-129289']],
                );
            }
        }

        return $findings;
    }

    /**
     * Detects code-level triggers for December 17, 2026 PHP core CVEs:
     *  - Apache mod_php virtual() subrequest (CVE-2026-150630)
     *  - mysqlnd gb18030 charset escaping bypass (CVE-2026-151070)
     *  - DateTimeZone::getTransitions() with tainted user-controlled bounds (CVE-2026-150739)
     *  - mail() 5th argument ($additional_params) passed tainted input (CVE-2026-128988)
     *
     * @return list<Finding>
     */
    private function analyzePhpDec2026CodePatterns(ScanTarget $target, ScanContext $context): array
    {
        if (
            stripos($target->content, 'virtual') === false
            && stripos($target->content, 'gb18030') === false
            && stripos($target->content, 'getTransitions') === false
            && stripos($target->content, 'timezone_transitions_get') === false
            && stripos($target->content, 'mail') === false
        ) {
            return [];
        }

        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $finder = new NodeFinder();
        $findings = [];
        $seenKeys = [];

        // Check whether the file declares its own `function virtual(...)` or imports `use function ...\virtual`
        $fileDefinesOrImportsVirtual = false;
        foreach ($finder->findInstanceOf($ast, Function_::class) as $fnDecl) {
            if (strtolower($fnDecl->name->toString()) === 'virtual') {
                $fileDefinesOrImportsVirtual = true;
                break;
            }
        }
        if (!$fileDefinesOrImportsVirtual) {
            foreach ($finder->findInstanceOf($ast, Use_::class) as $useStmt) {
                if ($useStmt->type !== Use_::TYPE_FUNCTION) {
                    continue;
                }
                foreach ($useStmt->uses as $u) {
                    $alias = $u->alias !== null ? $u->alias->toString() : $u->name->getLast();
                    if (strtolower($alias) === 'virtual') {
                        $fileDefinesOrImportsVirtual = true;
                        break 2;
                    }
                }
            }
        }
        if (!$fileDefinesOrImportsVirtual) {
            foreach ($finder->findInstanceOf($ast, GroupUse::class) as $groupUse) {
                foreach ($groupUse->uses as $u) {
                    if ($groupUse->type !== Use_::TYPE_FUNCTION && $u->type !== Use_::TYPE_FUNCTION) {
                        continue;
                    }
                    $alias = $u->alias !== null ? $u->alias->toString() : $u->name->getLast();
                    if (strtolower($alias) === 'virtual') {
                        $fileDefinesOrImportsVirtual = true;
                        break 2;
                    }
                }
            }
        }

        // 0. config/database.php (or DB config array) with 'charset' => 'gb18030' or env('DB_CHARSET', 'gb18030') — CVE-2026-151070
        $relLower = strtolower(str_replace('\\', '/', $target->relativePath));
        $looksLikeDbConfig = str_contains($relLower, 'database')
            || preg_match('/\b(?:mysql|mariadb|pdo|connections|driver|db_host|database)\b/i', $target->content) === 1;
        if ($looksLikeDbConfig && stripos($target->content, 'gb18030') !== false) {
            foreach ($finder->findInstanceOf($ast, Array_::class) as $arr) {
                foreach ($arr->items as $item) {
                    if (
                        $item !== null
                        && $item->key instanceof String_
                        && strtolower($item->key->value) === 'charset'
                        && $this->exprSpecifyingGb18030($item->value, [], false)
                    ) {
                        $line = $item->getStartLine();
                        $key = 'gb18030_cfg:' . $line;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                'Database configuration specifies `charset => gb18030`, exposing CVE-2026-151070 (mysqlnd escaping bypass SQL injection in mysqli_real_escape_string / PDO::quote / emulated prepares, CVSS Critical) on PHP < 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                                'Switch the database charset to `utf8mb4`, disable emulated prepares (PDO::ATTR_EMULATE_PREPARES => false), and upgrade PHP to >= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                                $line,
                                $target->lineAt($line),
                                Severity::critical(),
                                null,
                                ['cves' => ['CVE-2026-151070']]
                            );
                        }
                    }
                }
            }
        }

        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $stmts = $scope['stmts'];
            $scopeText = $this->scopeSliceForTarget($target, $scope);

            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                if (!$call->name instanceof Name) {
                    continue;
                }
                $fn = strtolower($call->name->toString());
                $args = $this->safeArgs($call);

                // 1. Apache mod_php virtual($uri) — CVE-2026-150630 (requires exactly 1 arg and not user-defined/imported)
                if (
                    $fn === 'virtual'
                    && count($args) === 1
                    && (!$fileDefinesOrImportsVirtual || $call->name instanceof FullyQualified)
                ) {
                    $line = $call->getStartLine();
                    $key = 'virtual:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            'Apache `virtual()` subrequest detected — triggers CVE-2026-150630 (mod_php memory corruption on aborted subrequests, CVSS 9.2) on PHP < 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                            'Avoid Apache virtual() subrequests, migrate to PHP-FPM, and upgrade PHP to >= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                            $line,
                            $target->lineAt($line),
                            Severity::high(),
                            null,
                            ['cves' => ['CVE-2026-150630']]
                        );
                    }
                }

                // 2a. mysqli_set_charset($conn, 'gb18030') — CVE-2026-151070
                if ($fn === 'mysqli_set_charset' && isset($args[1]) && $this->exprSpecifyingGb18030($args[1]->value, $scope, false)) {
                    $line = $call->getStartLine();
                    $key = 'gb18030_fn:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            'MySQL connection uses the `gb18030` charset, which is vulnerable to CVE-2026-151070 (mysqlnd escaping bypass SQL injection in mysqli_real_escape_string / PDO::quote / emulated prepares, CVSS Critical) on PHP < 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                            'Use `utf8mb4`, disable emulated prepares (PDO::ATTR_EMULATE_PREPARES => false), and upgrade PHP to >= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                            $line,
                            $target->lineAt($line),
                            Severity::critical(),
                            null,
                            ['cves' => ['CVE-2026-151070']]
                        );
                    }
                }

                // 2b. mysqli_options($conn, MYSQLI_SET_CHARSET_NAME, 'gb18030') — CVE-2026-151070
                if (
                    $fn === 'mysqli_options'
                    && count($args) >= 3
                    && $args[1]->value instanceof ConstFetch
                    && strtoupper($args[1]->value->name->toString()) === 'MYSQLI_SET_CHARSET_NAME'
                    && $this->exprSpecifyingGb18030($args[2]->value, $scope, false)
                ) {
                    $line = $call->getStartLine();
                    $key = 'gb18030_opt:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            'mysqli_options(..., MYSQLI_SET_CHARSET_NAME, "gb18030") configures the `gb18030` charset, exposing CVE-2026-151070 (mysqlnd escaping bypass SQL injection, CVSS Critical) on PHP < 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                            'Use `utf8mb4`, disable emulated prepares, and upgrade PHP to >= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                            $line,
                            $target->lineAt($line),
                            Severity::critical(),
                            null,
                            ['cves' => ['CVE-2026-151070']]
                        );
                    }
                }

                // 3. mail($to, $subj, $body, $headers, $taintedParams) or named arg additional_params: — CVE-2026-128988
                // Note: PHP's mail() runs escapeshellcmd() internally, which breaks escapeshellarg() quoting, so
                // escapeshellarg() does NOT neutralize taint on the 5th argument!
                if ($fn === 'mail' && $args !== []) {
                    $additionalParamsArg = null;
                    foreach ($args as $arg) {
                        if ($arg->name instanceof Identifier && strtolower($arg->name->toString()) === 'additional_params') {
                            $additionalParamsArg = $arg;
                            break;
                        }
                    }
                    if ($additionalParamsArg === null && isset($args[4]) && $args[4]->name === null) {
                        $additionalParamsArg = $args[4];
                    }
                    if (
                        $additionalParamsArg !== null
                        && $this->isTaintedMailAdditionalParams($additionalParamsArg->value, $scope, $context->taintAnalyzer)
                    ) {
                        $line = $call->getStartLine();
                        $key = 'mail_params:' . $line;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                'mail() passes untrusted input into the 5th ($additional_params) shell argument, exposing command injection (and CVE-2026-128988 legacy-charset shell-escaping bypass, CVSS Critical).',
                                'Never pass user-controlled data to the 5th argument of mail(); use Symfony Mailer / PHPMailer via SMTP and upgrade PHP to >= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                                $line,
                                $target->lineAt($line),
                                Severity::critical(),
                                null,
                                ['cves' => ['CVE-2026-128988']]
                            );
                        }
                    }
                }

                // 3b. Procedural timezone_transitions_get($tz, $start, $end) — CVE-2026-150739
                if ($fn === 'timezone_transitions_get' && count($args) >= 2) {
                    $boundArgs = [];
                    foreach ($args as $idx => $arg) {
                        if ($arg->name instanceof Identifier) {
                            $an = strtolower($arg->name->toString());
                            if (in_array($an, ['timestampbegin', 'timestampend', 'timestamp_begin', 'timestamp_end'], true)) {
                                $boundArgs[] = $arg;
                            }
                        } elseif ($idx >= 1) {
                            $boundArgs[] = $arg;
                        }
                    }
                    $hasTaintedBound = false;
                    foreach ($boundArgs as $arg) {
                        if (
                            $this->taintSourceForTimestampExpr($arg->value, $scope, $context->taintAnalyzer) !== null
                            && !$this->isTimestampBoundClamped($arg->value, $scope, $scopeText, $context->taintAnalyzer, $finder)
                        ) {
                            $hasTaintedBound = true;
                            break;
                        }
                    }
                    if ($hasTaintedBound) {
                        $line = $call->getStartLine();
                        $key = 'tz_transitions:' . $line;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                'timezone_transitions_get() receives unclamped user-controlled timestamp bounds, triggering CVE-2026-150739 (unbounded loop / CPU & memory DoS) on PHP < 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                                'Clamp timestamp bounds to a sane range (e.g. min/max within 1970–2100) and upgrade PHP to >= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                                $line,
                                $target->lineAt($line),
                                Severity::high(),
                                null,
                                ['cves' => ['CVE-2026-150739']]
                            );
                        }
                    }
                }
            }

            // 4. PDO DSN with charset=gb18030 (String_, InterpolatedString, Concat, $varExprs) — CVE-2026-151070
            foreach ($finder->findInstanceOf($stmts, New_::class) as $newExpr) {
                if (!$newExpr->class instanceof Name || strtolower($newExpr->class->getLast()) !== 'pdo') {
                    continue;
                }
                $args = $this->safeArgs($newExpr);
                if (isset($args[0]) && $this->exprSpecifyingGb18030($args[0]->value, $scope, true)) {
                    $line = $newExpr->getStartLine();
                    $key = 'pdo_gb18030:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            'PDO DSN specifies `charset=gb18030`, exposing CVE-2026-151070 (mysqlnd escaping bypass SQL injection in PDO::quote / emulated prepares, CVSS Critical) on PHP < 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                            'Use `charset=utf8mb4`, disable PDO::ATTR_EMULATE_PREPARES, and upgrade PHP to >= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                            $line,
                            $target->lineAt($line),
                            Severity::critical(),
                            null,
                            ['cves' => ['CVE-2026-151070']]
                        );
                    }
                }
            }

            // 5. $mysqli->set_charset('gb18030'), $mysqli->options(MYSQLI_SET_CHARSET_NAME, 'gb18030'), & $tz->getTransitions($taintedStart, ...)
            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                if (!$call->name instanceof Identifier) {
                    continue;
                }
                $method = strtolower($call->name->toString());
                $args = $this->safeArgs($call);

                if ($method === 'set_charset' && isset($args[0]) && $this->exprSpecifyingGb18030($args[0]->value, $scope, false)) {
                    $line = $call->getStartLine();
                    $key = 'mysqli_set_charset:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            'mysqli->set_charset("gb18030") exposes CVE-2026-151070 (mysqlnd escaping bypass SQL injection, CVSS Critical) on PHP < 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                            'Switch to `utf8mb4` with true prepared statements and upgrade PHP to >= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                            $line,
                            $target->lineAt($line),
                            Severity::critical(),
                            null,
                            ['cves' => ['CVE-2026-151070']]
                        );
                    }
                } elseif (
                    $method === 'options'
                    && count($args) >= 2
                    && $args[0]->value instanceof ConstFetch
                    && strtoupper($args[0]->value->name->toString()) === 'MYSQLI_SET_CHARSET_NAME'
                    && $this->exprSpecifyingGb18030($args[1]->value, $scope, false)
                ) {
                    $line = $call->getStartLine();
                    $key = 'mysqli_options:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            'mysqli->options(MYSQLI_SET_CHARSET_NAME, "gb18030") exposes CVE-2026-151070 (mysqlnd escaping bypass SQL injection, CVSS Critical) on PHP < 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                            'Switch to `utf8mb4` with true prepared statements and upgrade PHP to >= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                            $line,
                            $target->lineAt($line),
                            Severity::critical(),
                            null,
                            ['cves' => ['CVE-2026-151070']]
                        );
                    }
                } elseif ($method === 'gettransitions' && $args !== []) {
                    if (!$this->isDateTimeZoneReceiver($call->var, $scope, $scopeText)) {
                        continue;
                    }
                    $hasTaintedBound = false;
                    foreach ($args as $arg) {
                        if (
                            $this->taintSourceForTimestampExpr($arg->value, $scope, $context->taintAnalyzer) !== null
                            && !$this->isTimestampBoundClamped($arg->value, $scope, $scopeText, $context->taintAnalyzer, $finder)
                        ) {
                            $hasTaintedBound = true;
                            break;
                        }
                    }
                    if ($hasTaintedBound) {
                        $line = $call->getStartLine();
                        $key = 'tz_transitions:' . $line;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                'DateTimeZone::getTransitions() receives unclamped user-controlled timestamp bounds, triggering CVE-2026-150739 (unbounded loop / CPU & memory DoS) on PHP < 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                                'Clamp timestamp bounds to a sane range (e.g. min/max within 1970–2100) and upgrade PHP to >= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.',
                                $line,
                                $target->lineAt($line),
                                Severity::high(),
                                null,
                                ['cves' => ['CVE-2026-150739']]
                            );
                        }
                    }
                }
            }
        }

        return $findings;
    }

    /**
     * Evaluates a parsed PHP version string (e.g. "8.3.20", "8.1", "7.4.33") against known CVE waves
     * and configured minimum safe versions.
     *
     * @param array<string, string> $minVersions
     * @return list<Finding>
     */
    private function evaluatePhpVersion(
        string $version,
        string $sourceLabel,
        ScanTarget $target,
        ?int $line,
        ?string $snippet,
        array $minVersions
    ): array {
        if (preg_match('/^(\d+)\.(\d+)(?:\.(\d+))?/', trim($version), $m) !== 1) {
            return [];
        }

        $major = (int) $m[1];
        $minor = (int) $m[2];
        $hasPatch = isset($m[3]) && $m[3] !== '';
        $branch = $major . '.' . $minor;
        $fullVersion = $hasPatch ? ($major . '.' . $minor . '.' . (int) $m[3]) : null;

        // 1. End-of-Life PHP branch (< 8.2) — ALWAYS vulnerable even if only major.minor (e.g. php:8.1-fpm)
        if ($major < 8 || ($major === 8 && $minor < 2)) {
            $cves = [
                'CVE-2026-151113',
                'CVE-2026-150630',
                'CVE-2026-150691',
                'CVE-2026-151070',
                'CVE-2026-128988',
                'CVE-2026-150739',
                'CVE-2026-109618',
                'CVE-2026-109619',
                'CVE-2026-126714',
                'CVE-2026-129289',
                'CVE-2024-4577',
            ];

            return [$this->finding(
                $target,
                sprintf(
                    '%s uses End-of-Life PHP %s and needs upgrading to PHP 8.2+ (>= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1). Unsupported branches no longer receive upstream security fixes and are vulnerable to critical RCE flaws including the Dec 17, 2026 release (CVE-2026-151113, CVE-2026-150630, CVE-2026-150691, CVE-2026-151070, CVE-2026-128988, CVE-2026-150739), PHP2Shell (CVE-2026-109618, CVE-2026-109619), phpAfterShell (CVE-2026-126714), PHP-FPM request smuggling (CVE-2026-129289), and CVE-2024-4577.',
                    $sourceLabel,
                    $version
                ),
                'Upgrade PHP to at least PHP 8.2 (>= 8.2.37, >= 8.3.38, >= 8.4.29, >= 8.5.14, or >= 8.6.1; note PHP 8.2 reaches EOL Dec 31, 2026).',
                $line,
                $snippet,
                Severity::critical(),
                null,
                [
                    'php_version' => $version,
                    'branch' => $branch,
                    'cves' => $cves,
                ],
            )];
        }

        // For supported branches (>= 8.2), floating minor tags like "php:8.3-fpm" or "php-version: 8.3" have no patch digit; do not false-positive.
        if ($fullVersion === null) {
            return [];
        }

        $matchedCves = [];
        $matchedWaves = [];
        $highestSeverity = Severity::high();

        foreach (self::ADVISORY_WAVES as $wave) {
            $fixedInBranch = $wave['fixed'][$branch] ?? null;
            if ($fixedInBranch !== null && version_compare($fullVersion, $fixedInBranch, '<')) {
                $matchedWaves[] = $wave['name'];
                $matchedCves = array_merge($matchedCves, $wave['cves']);
                if ($wave['severity'] === Severity::CRITICAL) {
                    $highestSeverity = Severity::critical();
                }
            }
        }

        $minSafe = $minVersions[$branch] ?? null;
        $belowConfiguredMin = $minSafe !== null && version_compare($fullVersion, $minSafe, '<');

        if ($matchedCves === [] && !$belowConfiguredMin) {
            return [];
        }

        $matchedCves = array_values(array_unique($matchedCves));
        $targetVersion = $minSafe ?? ($branch . '.x latest');

        $detail = $matchedCves !== []
            ? sprintf(
                '%s runs vulnerable PHP %s — affected by %s (%s).',
                $sourceLabel,
                $fullVersion,
                implode('; ', $matchedWaves),
                implode(', ', $matchedCves)
            )
            : sprintf(
                '%s runs PHP %s, which is below the configured minimum patched version %s for branch %s.',
                $sourceLabel,
                $fullVersion,
                $targetVersion,
                $branch
            );

        return [$this->finding(
            $target,
            $detail,
            sprintf('Upgrade PHP %s to >= %s (and restart PHP-FPM / web server workers so patched binaries load).', $branch, $targetVersion),
            $line,
            $snippet,
            $matchedCves !== [] ? $highestSeverity : Severity::high(),
            null,
            [
                'php_version' => $fullVersion,
                'branch' => $branch,
                'min_safe_version' => $targetVersion,
                'cves' => $matchedCves,
            ],
        )];
    }

    /**
     * Extracts a PHP version from Docker image references such as:
     *   php:8.3.20-fpm, php-fpm:8.3.20, php-apache:8.3.20, serversideup/php:8.2.34-fpm-nginx,
     *   dunglas/frankenphp:1-php8.4.20, laravelsail/php81-composer, php:8.1-cli
     */
    private function extractPhpVersionFromDockerImage(string $image): ?string
    {
        $lower = strtolower($image);
        if (!str_contains($lower, 'php')) {
            return null;
        }

        // Strip digest @sha256:...
        if (str_contains($lower, '@')) {
            $lower = substr($lower, 0, (int) strpos($lower, '@'));
        }

        if (str_contains($lower, ':')) {
            [$repo, $tag] = explode(':', $lower, 2);
        } else {
            $repo = $lower;
            $tag = '';
        }

        if ($tag !== '') {
            // frankenphp:1.3-php8.4.20 or similar phpX.Y.Z tag suffix
            if (preg_match('/php[-_]?(\d+\.\d+(?:\.\d+)?)/', $tag, $m) === 1) {
                return $m[1];
            }

            // Standard php:8.3.20-fpm, php-fpm:8.3.20, php-apache:8.3.20, serversideup/php:8.2.34-fpm-nginx
            if (
                preg_match('/(?:^|\/)php(?:-(?:fpm|apache|cli|zts|cgi|nginx))?$/', $repo) === 1
                && preg_match('/^(\d+\.\d+(?:\.\d+)?)(?:$|-)/', $tag, $m) === 1
            ) {
                return $m[1];
            }
        }

        // Dotted version in repo name: e.g. org/php8.1-fpm, org/php-8.1-cli
        if (preg_match('/(?:^|[\/_-])php[-_]?(\d+\.\d+(?:\.\d+)?)(?:$|[\/_-])/', $repo, $m) === 1) {
            return $m[1];
        }

        // Compact 2-digit version in repo name: e.g. laravelsail/php81-composer, laravelsail/php74-composer:latest
        if (preg_match('/(?:^|[\/_-])php([578])(\d)(?:$|[\/_-])/', $repo, $m) === 1) {
            return $m[1] . '.' . $m[2];
        }

        return null;
    }

    /**
     * Returns an EOL PHP version string ONLY when a composer.json `require.php` constraint
     * locks the project exclusively to End-of-Life PHP (< 8.2). Open lower bounds such as
     * `>=7.4`, `>=8.0`, `>=8.1`, `^8.0`, and `^8.1` allow PHP 8.2+ and return null.
     */
    private function extractEolLockedVersion(string $constraint): ?string
    {
        $constraint = trim($constraint);
        if ($constraint === '') {
            return null;
        }

        $alternatives = preg_split('/\s*\|\|?\s*/', $constraint);
        if (!is_array($alternatives) || $alternatives === []) {
            return null;
        }

        $eolVersion = null;
        foreach ($alternatives as $alt) {
            $altVer = $this->extractEolLockedBranch(trim($alt));
            if ($altVer === null) {
                // At least one OR-branch permits PHP >= 8.2
                return null;
            }
            $eolVersion = $altVer;
        }

        return $eolVersion;
    }

    private function extractEolLockedBranch(string $alt): ?string
    {
        if ($alt === '') {
            return null;
        }

        // Caret on PHP 5.x or 7.x (^5.6, ^7.4, ^7.4.0) is locked to < 6.0 / < 8.0.
        // Note: ^8.0 and ^8.1 allow up to < 9.0 (including 8.2–8.6), so they are NOT EOL-locked!
        if (preg_match('/^\^((?:5|7)\.\d+)(?:\.\d+)?$/', $alt, $m) === 1) {
            return $m[1];
        }

        // Tilde on PHP 5.x / 7.x (~7.4, ~7.4.0) is locked to < 8.0;
        // Tilde with 3 segments on 8.0.x / 8.1.x (~8.0.0, ~8.1.0) is locked to < 8.1 / < 8.2.
        // Note: 2-segment ~8.0 / ~8.1 means >=8.0 <9.0, so NOT EOL-locked.
        if (preg_match('/^~((?:5|7)\.\d+)(?:\.\d+)?$/', $alt, $m) === 1) {
            return $m[1];
        }
        if (preg_match('/^~(8\.[01])\.\d+$/', $alt, $m) === 1) {
            return $m[1];
        }

        // Wildcard constraints: 7.4.*, 8.0.*, 8.1.*, 5.6.*, 7.*, 5.*
        if (preg_match('/^((?:5|7)\.\d+|8\.[01])\.(?:\*|x)$/i', $alt, $m) === 1) {
            return $m[1];
        }
        if (preg_match('/^([57])\.(?:\*|x)$/i', $alt, $m) === 1) {
            return $m[1] . '.0';
        }

        // Exact 2-part or 3-part EOL pin: 7.4, 8.1, =8.1, 7.4.33, 8.1.25
        if (preg_match('/^={0,2}((?:5|7)\.\d+|8\.[01])(?:\.\d+)?$/', $alt, $m) === 1) {
            return $m[1];
        }

        // Explicit upper-bound constraints (standalone or compound like ">=7.4 <8.2", "<=8.1", "<8.2")
        // Use `(?![.\d])` instead of `\b` so `">=8.1 <8.2.15"` does NOT falsely match `8.2` before `.15`.
        if (preg_match('/<=\s*((?:5|7)\.\d+|8\.[01])(?:\.\d+)?(?![.\d])/', $alt, $m) === 1) {
            return $m[1];
        }
        if (preg_match('/(?<![<=])<\s*((?:5|7)\.\d+|8\.[01](?:\.\d+)?|8\.2(?:\.0)?)(?![.\d])/', $alt, $m) === 1) {
            $bound = $m[1];
            if (str_starts_with($bound, '8.2')) {
                return '8.1';
            }
            if (str_starts_with($bound, '8.1')) {
                return '8.0';
            }
            if (str_starts_with($bound, '8.0')) {
                return '7.4';
            }

            return $bound;
        }

        return null;
    }

    private function findComposerPhpLine(ScanTarget $target, string $sectionKey, string $expectedValue): ?int
    {
        $lines = $target->lines();
        $inSection = false;
        $depth = 0;

        foreach ($lines as $idx => $line) {
            if (!$inSection) {
                if (preg_match('/"' . preg_quote($sectionKey, '/') . '"\s*:\s*\{/', $line, $m, PREG_OFFSET_CAPTURE) === 1) {
                    $inSection = true;
                    $tail = substr($line, (int) $m[0][1] + strlen($m[0][0]) - 1);
                    if (
                        preg_match('/"php"\s*:\s*"' . preg_quote($expectedValue, '/') . '"/', $tail) === 1
                        || preg_match('/"php"\s*:/', $tail) === 1
                    ) {
                        return $idx + 1;
                    }
                    $depth = substr_count($tail, '{') - substr_count($tail, '}');
                    if ($depth <= 0) {
                        $inSection = false;
                        $depth = 0;
                    }
                }
                continue;
            }

            if ($depth === 1 && preg_match('/"php"\s*:/', $line) === 1) {
                return $idx + 1;
            }

            $depth += substr_count($line, '{') - substr_count($line, '}');
            if ($depth <= 0) {
                $inSection = false;
                $depth = 0;
            }
        }

        // Fallback: line containing both "php" and the value, then any "php"
        foreach ($lines as $idx => $line) {
            if (str_contains($line, '"php"') && str_contains($line, $expectedValue)) {
                return $idx + 1;
            }
        }

        return $this->findLineContaining($target, '"php"');
    }

    private function isActiveOpcacheJitMode(string $mode): bool
    {
        $clean = trim($mode, " \t\r\n\"'");

        return preg_match('/^(?:tracing|function|on|[01][0-2][0-5][1-5])$/i', $clean) === 1;
    }

    private function isDisabledOpcacheJitMode(string $mode): bool
    {
        $clean = strtolower(trim($mode, " \t\r\n\"'"));
        if (in_array($clean, ['off', 'disable', 'disabled', '0', 'false', 'no', 'none'], true)) {
            return true;
        }

        // 4-digit CRTO mode where optimization trigger digit (4th digit) is 0 disables JIT
        return preg_match('/^\d{3}0$/', $clean) === 1;
    }

    private function isNonZeroByteSize(string $size): bool
    {
        $clean = trim($size, " \t\r\n\"'");
        if (preg_match('/^(\d+)\s*[kmgt]?b?$/i', $clean, $m) !== 1) {
            return false;
        }

        return (int) $m[1] > 0;
    }

    /**
     * Checks whether the receiver of ->getTransitions() looks like a DateTimeZone instance
     * (and NOT a Symfony Workflow / StateMachine / FSM object).
     *
     * @param array<string, mixed> $scope
     */
    private function isDateTimeZoneReceiver(Node\Expr $receiver, array $scope, string $scopeText): bool
    {
        if ($receiver instanceof New_) {
            return $receiver->class instanceof Name
                && strtolower($receiver->class->getLast()) === 'datetimezone';
        }

        if ($receiver instanceof MethodCall && $receiver->name instanceof Identifier) {
            $m = strtolower($receiver->name->toString());
            if ($m === 'gettimezone') {
                return true;
            }
            if (preg_match('/workflow|statemachine|fsm|transition/i', $m) === 1) {
                return false;
            }

            return stripos($scopeText, 'DateTimeZone') !== false
                && preg_match('/Workflow|StateMachine/i', $scopeText) !== 1;
        }

        if ($receiver instanceof PropertyFetch && $receiver->name instanceof Identifier) {
            $prop = strtolower($receiver->name->toString());
            if (preg_match('/workflow|state_?machine|fsm|graph|automaton/i', $prop) === 1) {
                return false;
            }
            if (preg_match('/(?:^|_)tz$|^tz$|timezone|time_zone|dtz/i', $prop) === 1) {
                return true;
            }

            return stripos($scopeText, 'DateTimeZone') !== false
                && preg_match('/Workflow|StateMachine/i', $scopeText) !== 1;
        }

        if ($receiver instanceof Variable && is_string($receiver->name)) {
            $varName = $receiver->name;
            $lowerVar = strtolower($varName);

            /** @var array<string, Node\Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];
            if (isset($varExprs[$varName])) {
                $assigned = $varExprs[$varName];
                if ($assigned instanceof New_ && $assigned->class instanceof Name) {
                    return strtolower($assigned->class->getLast()) === 'datetimezone';
                }
                if ($assigned instanceof FuncCall && $assigned->name instanceof Name && strtolower($assigned->name->toString()) === 'timezone_open') {
                    return true;
                }
                if ($assigned instanceof MethodCall && $assigned->name instanceof Identifier && strtolower($assigned->name->toString()) === 'gettimezone') {
                    return true;
                }
            }

            // Inspect parameter type hints on enclosing method/function
            $scopeNode = $scope['node'] ?? null;
            if ($scopeNode instanceof ClassMethod || $scopeNode instanceof Function_) {
                foreach ($scopeNode->getParams() as $param) {
                    if ($param->var instanceof Variable && $param->var->name === $varName && $param->type !== null) {
                        $typeName = null;
                        if ($param->type instanceof Name) {
                            $typeName = strtolower($param->type->getLast());
                        } elseif ($param->type instanceof Node\NullableType && $param->type->type instanceof Name) {
                            $typeName = strtolower($param->type->type->getLast());
                        }
                        if ($typeName !== null) {
                            return $typeName === 'datetimezone';
                        }
                    }
                }
            }

            if (preg_match('/workflow|state_?machine|fsm|graph|automaton|registry/i', $lowerVar) === 1) {
                return false;
            }
            if (preg_match('/^(?:tz|timezone|time_?zone|dtz|date_?time_?zone)$|timezone|_tz$/i', $lowerVar) === 1) {
                return true;
            }

            return preg_match('/DateTimeZone|timezone_open|getTimezone/i', $scopeText) === 1
                && preg_match('/Workflow|StateMachine/i', $scopeText) !== 1;
        }

        return stripos($scopeText, 'DateTimeZone') !== false
            && preg_match('/Workflow|StateMachine/i', $scopeText) !== 1;
    }

    /**
     * Checks whether a DateTimeZone::getTransitions() timestamp bound is clamped on BOTH
     * lower AND upper sides with non-tainted bounds (e.g. nested min()+max(), clamp(),
     * Laravel `between:`, filter_var min_range+max_range, or both `<`/`<=` and `>`/`>=`
     * comparisons against untainted bounds). A single `max(0, $x)` or `min($a, $b)` of
     * two tainted variables does NOT suppress the finding.
     *
     * @param array<string, mixed> $scope
     */
    private function isTimestampBoundClamped(
        Expr $expr,
        array $scope,
        string $scopeText,
        PhpTaintAnalyzer $taint,
        NodeFinder $finder
    ): bool {
        while ($expr instanceof Cast) {
            $expr = $expr->expr;
        }

        // 1. Direct clamp() or nested min()/max() with untainted bounds on the argument expression itself
        [$hasLower, $hasUpper] = $this->detectMinMaxClampOnExpr($expr, $scope, $taint);
        if ($hasLower && $hasUpper) {
            return true;
        }

        // 2. Key-scoped validation rules enforcing BOTH lower and upper bounds (`between:`, `min:` + `max:`, `filter_var`/`filter_input` `min_range` + `max_range`)
        //    ONLY matched against the specific timestamp variable/input key name(s) in the current scope's AST statements
        //    (never matching unrelated fields like `'page' => 'integer|min:1|max:100'` or separate functions in top-level files).
        /** @var list<Node> $stmts */
        $stmts = $scope['stmts'] ?? [];
        $candidateKeys = $this->extractTimestampInputKeys($expr, $scope);
        if ($this->isTimestampValidatedWithBoundsInStmts($expr, $candidateKeys, $scope, $stmts, $finder)) {
            return true;
        }

        // 3. Variable-level clamping across statements in scope (sequential max()+min(), clamp(), or both < and > guards against untainted bounds)
        if ($expr instanceof Variable && is_string($expr->name)) {
            $v = $expr->name;

            // Check every assignment `$v = ...` in the scope (handles `$v = max(0, $v); $v = min(2000000000, $v);`)
            foreach ($finder->findInstanceOf($stmts, Node\Expr\Assign::class) as $assign) {
                if ($assign->var instanceof Variable && $assign->var->name === $v) {
                    [$lo, $hi] = $this->detectMinMaxClampOnExpr($assign->expr, $scope, $taint);
                    $hasLower = $hasLower || $lo;
                    $hasUpper = $hasUpper || $hi;
                    if ($hasLower && $hasUpper) {
                        return true;
                    }
                }
            }

            // Check comparison guards in AST: require BOTH a `<`/`<=` side and a `>`/`>=` side against UNTAINTED bounds
            $hasLessGuard = false;
            $hasGreaterGuard = false;
            $comparisons = $finder->find($stmts, static fn (Node $n): bool =>
                $n instanceof Smaller || $n instanceof SmallerOrEqual || $n instanceof Greater || $n instanceof GreaterOrEqual
            );
            foreach ($comparisons as $cmp) {
                if (
                    !$cmp instanceof Smaller
                    && !$cmp instanceof SmallerOrEqual
                    && !$cmp instanceof Greater
                    && !$cmp instanceof GreaterOrEqual
                ) {
                    continue;
                }
                $leftIsVar = $this->unwrapCast($cmp->left) instanceof Variable && $this->unwrapCast($cmp->left)->name === $v;
                $rightIsVar = $this->unwrapCast($cmp->right) instanceof Variable && $this->unwrapCast($cmp->right)->name === $v;

                if ($leftIsVar && !$rightIsVar && $this->taintSourceForTimestampExpr($cmp->right, $scope, $taint) === null) {
                    if ($cmp instanceof Smaller || $cmp instanceof SmallerOrEqual) {
                        $hasLessGuard = true;
                    } else {
                        $hasGreaterGuard = true;
                    }
                } elseif ($rightIsVar && !$leftIsVar && $this->taintSourceForTimestampExpr($cmp->left, $scope, $taint) === null) {
                    // Flipped operands: `$bound < $v` === `$v > $bound`
                    if ($cmp instanceof Smaller || $cmp instanceof SmallerOrEqual) {
                        $hasGreaterGuard = true;
                    } else {
                        $hasLessGuard = true;
                    }
                }

                if ($hasLessGuard && $hasGreaterGuard) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Returns [hasLowerBound, hasUpperBound] contributed by `clamp()`, `max()` (with untainted bound),
     * and `min()` (with untainted bound) nested inside an expression.
     *
     * @param array<string, mixed> $scope
     * @param array<string, bool> $visited
     * @return array{0: bool, 1: bool}
     */
    private function detectMinMaxClampOnExpr(Expr $expr, array $scope, PhpTaintAnalyzer $taint, array $visited = []): array
    {
        $expr = $this->unwrapCast($expr);

        if ($expr instanceof Variable && is_string($expr->name) && !isset($visited[$expr->name])) {
            /** @var array<string, Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];
            if (isset($varExprs[$expr->name])) {
                $visited[$expr->name] = true;

                return $this->detectMinMaxClampOnExpr($varExprs[$expr->name], $scope, $taint, $visited);
            }

            return [false, false];
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            $fn = strtolower($expr->name->toString());
            $args = $this->safeArgs($expr);

            if ($fn === 'clamp' && count($args) >= 3) {
                $loSafe = $this->taintSourceForTimestampExpr($args[1]->value, $scope, $taint) === null;
                $hiSafe = $this->taintSourceForTimestampExpr($args[2]->value, $scope, $taint) === null;

                return [$loSafe, $hiSafe];
            }

            if ($fn === 'min' || $fn === 'max') {
                $hasUntaintedBound = false;
                $nestedLo = false;
                $nestedHi = false;

                foreach ($args as $arg) {
                    if ($this->taintSourceForTimestampExpr($arg->value, $scope, $taint) === null) {
                        $hasUntaintedBound = true;
                    } else {
                        [$cLo, $cHi] = $this->detectMinMaxClampOnExpr($arg->value, $scope, $taint, $visited);
                        $nestedLo = $nestedLo || $cLo;
                        $nestedHi = $nestedHi || $cHi;
                    }
                }

                $lo = $nestedLo || ($fn === 'max' && $hasUntaintedBound);
                $hi = $nestedHi || ($fn === 'min' && $hasUntaintedBound);

                return [$lo, $hi];
            }
        }

        return [false, false];
    }

    /**
     * Evaluates whether a timestamp bound expression depends on untrusted client input,
     * traversing numeric/timestamp functions (`min`, `max`, `clamp`, `strtotime`, `intval`, etc.),
     * casts, arithmetic ops, coalesce/ternary, `$request->integer()`, and `$varExprs`.
     *
     * @param array<string, mixed> $scope
     * @param array<string, bool> $visited
     */
    private function taintSourceForTimestampExpr(
        Expr $expr,
        array $scope,
        PhpTaintAnalyzer $taint,
        array $visited = []
    ): ?string {
        $direct = $taint->taintSourceForScope($expr, $scope, null, true);
        if ($direct !== null) {
            return $direct;
        }

        if ($expr instanceof Cast) {
            return $this->taintSourceForTimestampExpr($expr->expr, $scope, $taint, $visited);
        }

        if ($expr instanceof Coalesce) {
            return $this->taintSourceForTimestampExpr($expr->left, $scope, $taint, $visited)
                ?? $this->taintSourceForTimestampExpr($expr->right, $scope, $taint, $visited);
        }

        if ($expr instanceof Ternary) {
            $trueBranch = $expr->if ?? $expr->cond;

            return $this->taintSourceForTimestampExpr($trueBranch, $scope, $taint, $visited)
                ?? $this->taintSourceForTimestampExpr($expr->else, $scope, $taint, $visited);
        }

        if ($expr instanceof BinaryOp) {
            return $this->taintSourceForTimestampExpr($expr->left, $scope, $taint, $visited)
                ?? $this->taintSourceForTimestampExpr($expr->right, $scope, $taint, $visited);
        }

        if ($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) {
            $m = $expr->name instanceof Identifier ? strtolower($expr->name->toString()) : '';
            if (in_array($m, ['integer', 'float', 'input', 'post', 'query', 'get'], true)) {
                /** @var array<string, bool> $requestVars */
                $requestVars = $scope['requestVars'] ?? [];
                if (
                    ($expr->var instanceof Variable && is_string($expr->var->name) && (isset($requestVars[$expr->var->name]) || stripos($expr->var->name, 'request') !== false))
                    || ($expr->var instanceof FuncCall && $expr->var->name instanceof Name && strtolower($expr->var->name->toString()) === 'request')
                ) {
                    return '$request->' . $m . '()';
                }
            }
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            $fn = strtolower($expr->name->toString());
            if (in_array($fn, ['min', 'max', 'clamp', 'abs', 'intval', 'floatval', 'doubleval', 'round', 'floor', 'ceil', 'strtotime', 'mktime', 'gmmktime'], true)) {
                foreach ($this->safeArgs($expr) as $arg) {
                    $src = $this->taintSourceForTimestampExpr($arg->value, $scope, $taint, $visited);
                    if ($src !== null) {
                        return $src;
                    }
                }
            }
        }

        if ($expr instanceof Variable && is_string($expr->name) && !isset($visited[$expr->name])) {
            /** @var array<string, Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];
            if (isset($varExprs[$expr->name])) {
                $visited[$expr->name] = true;

                return $this->taintSourceForTimestampExpr($varExprs[$expr->name], $scope, $taint, $visited);
            }
        }

        return null;
    }

    private function unwrapCast(Expr $expr): Expr
    {
        while ($expr instanceof Cast) {
            $expr = $expr->expr;
        }

        return $expr;
    }

    /**
     * Checks whether mail()'s 5th argument ($additional_params) carries untrusted input.
     * Deliberately passes `null` (not `TaintState::SHELL`) and ignores `escapeshellarg()`,
     * because PHP's `mail()` internally runs `escapeshellcmd()` which breaks `escapeshellarg()` quoting.
     *
     * @param array<string, mixed> $scope
     * @param array<string, bool> $visited
     */
    private function isTaintedMailAdditionalParams(
        Expr $expr,
        array $scope,
        PhpTaintAnalyzer $taint,
        array $visited = []
    ): bool {
        // Pure integer/numeric/boolean casts or numeric functions (e.g. `-fuser . (int)$_POST['id'] . '@example.com'`)
        // cannot inject shell flags, spaces, quotes, or legacy-charset bytes into mail()'s 5th argument.
        if ($this->isPureNumericOrBoolExpr($expr, $scope, $visited)) {
            return false;
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            $fn = strtolower($expr->name->toString());
            if ($fn === 'escapeshellarg' || $fn === 'escapeshellcmd') {
                foreach ($this->safeArgs($expr) as $arg) {
                    if ($this->isTaintedMailAdditionalParams($arg->value, $scope, $taint, $visited)) {
                        return true;
                    }
                }

                return false;
            }
        }

        if ($expr instanceof Concat) {
            return $this->isTaintedMailAdditionalParams($expr->left, $scope, $taint, $visited)
                || $this->isTaintedMailAdditionalParams($expr->right, $scope, $taint, $visited);
        }

        if ($expr instanceof InterpolatedString) {
            foreach ($expr->parts as $part) {
                if ($part instanceof Expr && $this->isTaintedMailAdditionalParams($part, $scope, $taint, $visited)) {
                    return true;
                }
            }

            return false;
        }

        if ($expr instanceof Coalesce) {
            return $this->isTaintedMailAdditionalParams($expr->left, $scope, $taint, $visited)
                || $this->isTaintedMailAdditionalParams($expr->right, $scope, $taint, $visited);
        }

        if ($expr instanceof Ternary) {
            $trueBranch = $expr->if ?? $expr->cond;

            return $this->isTaintedMailAdditionalParams($trueBranch, $scope, $taint, $visited)
                || $this->isTaintedMailAdditionalParams($expr->else, $scope, $taint, $visited);
        }

        if ($expr instanceof Cast) {
            // Numeric/boolean casts already returned false above; string/array/object casts still preserve taint.
            return $this->isTaintedMailAdditionalParams($expr->expr, $scope, $taint, $visited);
        }

        if ($expr instanceof Variable && is_string($expr->name) && !isset($visited[$expr->name])) {
            /** @var array<string, Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];
            if (isset($varExprs[$expr->name])) {
                $visited[$expr->name] = true;
                if ($this->isPureNumericOrBoolExpr($varExprs[$expr->name], $scope, $visited)) {
                    return false;
                }
                if ($this->isTaintedMailAdditionalParams($varExprs[$expr->name], $scope, $taint, $visited)) {
                    return true;
                }
            }
        }

        // Evaluate with ignoreNumericCast=false so numeric casts do not taint, while escapeshellarg()
        // still preserves non-SHELL taint bits when requiredMask is null.
        return $taint->taintSourceForScope($expr, $scope, null, false) !== null;
    }

    /**
     * @param array<string, mixed> $scope
     * @param array<string, bool> $visited
     */
    private function isPureNumericOrBoolExpr(Expr $expr, array $scope, array $visited = []): bool
    {
        if ($expr instanceof Cast\Int_ || $expr instanceof Cast\Double || $expr instanceof Cast\Bool_) {
            return true;
        }
        if ($expr instanceof Node\Scalar\Int_ || $expr instanceof Node\Scalar\Float_) {
            return true;
        }
        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            $fn = strtolower($expr->name->toString());
            if (in_array($fn, ['intval', 'floatval', 'doubleval', 'boolval', 'abs', 'count', 'strlen', 'floor', 'ceil', 'round'], true)) {
                return true;
            }
        }
        if ($expr instanceof MethodCall && $expr->name instanceof Identifier) {
            $m = strtolower($expr->name->toString());
            if (in_array($m, ['integer', 'float', 'boolean'], true)) {
                return true;
            }
        }
        if ($expr instanceof Variable && is_string($expr->name) && !isset($visited[$expr->name])) {
            /** @var array<string, Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];
            if (isset($varExprs[$expr->name])) {
                $visited[$expr->name] = true;

                return $this->isPureNumericOrBoolExpr($varExprs[$expr->name], $scope, $visited);
            }
        }

        return false;
    }

    /**
     * Slices only the lines belonging to the current scope (for top-level scopes where `$scope['node'] === null`,
     * concatenates only executable top-level statement lines so separate functions/classes never leak into `$scopeText`).
     *
     * @param array<string, mixed> $scope
     */
    private function scopeSliceForTarget(ScanTarget $target, array $scope): string
    {
        if ($scope['node'] !== null) {
            return $target->sliceLines($scope['node']->getStartLine(), $scope['node']->getEndLine());
        }

        /** @var list<Node> $stmts */
        $stmts = $scope['stmts'] ?? [];
        if ($stmts === []) {
            return '';
        }

        $chunks = [];
        foreach ($stmts as $stmt) {
            $start = $stmt->getStartLine();
            $end = $stmt->getEndLine();
            if ($start > 0 && $end >= $start) {
                $chunks[] = $target->sliceLines($start, $end);
            }
        }

        return implode("\n", $chunks);
    }

    /**
     * Extracts variable names and request/superglobal input keys associated with a timestamp expression
     * (e.g. `$start = $request->integer('from')` -> `['start', 'from']`).
     *
     * @param array<string, mixed> $scope
     * @param array<string, bool> $visited
     * @return list<string>
     */
    private function extractTimestampInputKeys(Expr $expr, array $scope, array $visited = []): array
    {
        $expr = $this->unwrapCast($expr);
        $keys = [];

        if ($expr instanceof Variable && is_string($expr->name)) {
            $keys[] = $expr->name;
            if (!isset($visited[$expr->name])) {
                $visited[$expr->name] = true;
                /** @var array<string, Expr> $varExprs */
                $varExprs = $scope['varExprs'] ?? [];
                if (isset($varExprs[$expr->name])) {
                    $keys = array_merge($keys, $this->extractTimestampInputKeys($varExprs[$expr->name], $scope, $visited));
                }
            }
        } elseif ($expr instanceof Node\Expr\ArrayDimFetch && $expr->dim instanceof String_) {
            $keys[] = $expr->dim->value;
        } elseif (($expr instanceof MethodCall || $expr instanceof NullsafeMethodCall) && $expr->name instanceof Identifier) {
            $m = strtolower($expr->name->toString());
            if (in_array($m, ['input', 'query', 'post', 'get', 'integer', 'float', 'date', 'string', 'str', 'validated'], true)) {
                $args = $this->safeArgs($expr);
                if (isset($args[0]) && $args[0]->value instanceof String_) {
                    $keys[] = $args[0]->value->value;
                }
            }
        } elseif ($expr instanceof FuncCall && $expr->name instanceof Name) {
            $fn = strtolower($expr->name->toString());
            $args = $this->safeArgs($expr);
            if ($fn === 'filter_input' && isset($args[1]) && $args[1]->value instanceof String_) {
                $keys[] = $args[1]->value->value;
            } elseif (in_array($fn, ['intval', 'floatval', 'doubleval', 'abs', 'round', 'floor', 'ceil', 'strtotime', 'filter_var'], true) && isset($args[0])) {
                $keys = array_merge($keys, $this->extractTimestampInputKeys($args[0]->value, $scope, $visited));
            }
        } elseif ($expr instanceof Coalesce) {
            $keys = array_merge(
                $this->extractTimestampInputKeys($expr->left, $scope, $visited),
                $this->extractTimestampInputKeys($expr->right, $scope, $visited)
            );
        } elseif ($expr instanceof Ternary) {
            $trueBranch = $expr->if ?? $expr->cond;
            $keys = array_merge(
                $this->extractTimestampInputKeys($trueBranch, $scope, $visited),
                $this->extractTimestampInputKeys($expr->else, $scope, $visited)
            );
        }

        return array_values(array_unique(array_filter($keys, static function (string $k): bool {
            return $k !== '';
        })));
    }

    /**
     * Checks whether the specific timestamp expression or any of its input keys has BOTH lower and upper
     * bounds validated in the current scope via Laravel validation rules (`'start' => '...min:...max:...'` /
     * `'start' => '...between:...'`) or `filter_var`/`filter_input` (`min_range` + `max_range`).
     *
     * @param list<string> $candidateKeys
     * @param array<string, mixed> $scope
     * @param list<Node> $stmts
     */
    private function isTimestampValidatedWithBoundsInStmts(
        Expr $expr,
        array $candidateKeys,
        array $scope,
        array $stmts,
        NodeFinder $finder
    ): bool {
        /** @var array<string, Expr> $varExprs */
        $varExprs = $scope['varExprs'] ?? [];

        // 1. Direct or assigned `filter_var($x, FILTER_VALIDATE_INT, ['options' => ['min_range' => ..., 'max_range' => ...]])`
        //    or `filter_input(INPUT_*, 'key', FILTER_VALIDATE_INT, ...)`
        if ($this->exprIsBoundedFilterCall($expr, $varExprs)) {
            return true;
        }
        $lowerKeys = array_map('strtolower', $candidateKeys);

        foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $fc) {
            if (!$fc->name instanceof Name) {
                continue;
            }
            $fn = strtolower($fc->name->toString());
            if ($fn !== 'filter_var' && $fn !== 'filter_input') {
                continue;
            }
            if (!$this->exprIsBoundedFilterCall($fc, $varExprs)) {
                continue;
            }
            $args = $this->safeArgs($fc);
            if ($fn === 'filter_var' && isset($args[0])) {
                $fcKeys = array_map('strtolower', $this->extractTimestampInputKeys($args[0]->value, $scope));
                if (array_intersect($lowerKeys, $fcKeys) !== []) {
                    return true;
                }
            } elseif ($fn === 'filter_input' && isset($args[1]) && $args[1]->value instanceof String_) {
                if (in_array(strtolower($args[1]->value->value), $lowerKeys, true)) {
                    return true;
                }
            }
        }

        if ($lowerKeys === []) {
            return false;
        }

        // 2. Laravel validation rules arrays (`$request->validate([...])`, `Validator::make(..., [...])`, etc.)
        //    Match ONLY rules declared for one of $candidateKeys!
        foreach ($finder->findInstanceOf($stmts, Array_::class) as $arr) {
            foreach ($arr->items as $item) {
                if ($item === null || !$item->key instanceof String_) {
                    continue;
                }
                if (!in_array(strtolower($item->key->value), $lowerKeys, true)) {
                    continue;
                }
                if ($this->validationRuleExprHasBothBounds($item->value)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @param array<string, Expr> $varExprs
     */
    private function exprIsBoundedFilterCall(Expr $expr, array $varExprs, int $depth = 0): bool
    {
        if ($depth > 4) {
            return false;
        }
        $expr = $this->unwrapCast($expr);

        if ($expr instanceof Variable && is_string($expr->name) && isset($varExprs[$expr->name])) {
            return $this->exprIsBoundedFilterCall($varExprs[$expr->name], $varExprs, $depth + 1);
        }

        if (!$expr instanceof FuncCall || !$expr->name instanceof Name) {
            return false;
        }
        $fn = strtolower($expr->name->toString());
        $args = $this->safeArgs($expr);
        $optsIdx = $fn === 'filter_var' ? 2 : ($fn === 'filter_input' ? 3 : null);
        if ($optsIdx === null || !isset($args[$optsIdx])) {
            return false;
        }

        return $this->optionsExprHasMinAndMaxRange($args[$optsIdx]->value, $varExprs, 0);
    }

    /**
     * @param array<string, Expr> $varExprs
     */
    private function optionsExprHasMinAndMaxRange(Expr $expr, array $varExprs, int $depth): bool
    {
        if ($depth > 4) {
            return false;
        }
        if ($expr instanceof Variable && is_string($expr->name) && isset($varExprs[$expr->name])) {
            return $this->optionsExprHasMinAndMaxRange($varExprs[$expr->name], $varExprs, $depth + 1);
        }
        if (!$expr instanceof Array_) {
            return false;
        }

        $hasMin = false;
        $hasMax = false;
        foreach ($expr->items as $item) {
            if ($item === null || !$item->key instanceof String_) {
                continue;
            }
            $k = strtolower($item->key->value);
            if ($k === 'min_range') {
                $hasMin = true;
            } elseif ($k === 'max_range') {
                $hasMax = true;
            } elseif ($k === 'options' && $this->optionsExprHasMinAndMaxRange($item->value, $varExprs, $depth + 1)) {
                return true;
            }
        }

        return $hasMin && $hasMax;
    }

    private function validationRuleExprHasBothBounds(Expr $ruleExpr): bool
    {
        $tokens = [];
        if ($ruleExpr instanceof String_) {
            foreach (explode('|', $ruleExpr->value) as $part) {
                $tokens[] = strtolower(trim($part));
            }
        } elseif ($ruleExpr instanceof Array_) {
            foreach ($ruleExpr->items as $sub) {
                if ($sub !== null && $sub->value instanceof String_) {
                    foreach (explode('|', $sub->value->value) as $part) {
                        $tokens[] = strtolower(trim($part));
                    }
                }
            }
        } else {
            return false;
        }

        $hasMin = false;
        $hasMax = false;
        foreach ($tokens as $tok) {
            if (preg_match('/^between\s*:\s*-?\d+\s*,\s*-?\d+$/', $tok) === 1) {
                return true;
            }
            if (preg_match('/^min\s*:\s*-?\d+$/', $tok) === 1) {
                $hasMin = true;
            } elseif (preg_match('/^max\s*:\s*-?\d+$/', $tok) === 1) {
                $hasMax = true;
            }
        }

        return $hasMin && $hasMax;
    }

    /**
     * Detects `gb18030` charset across literal strings, InterpolatedString, Concat, $varExprs,
     * Coalesce/Ternary, and `env('DB_CHARSET', 'gb18030')` config defaults.
     *
     * @param array<string, mixed> $scope
     * @param array<string, bool> $visited
     */
    private function exprSpecifyingGb18030(
        Expr $expr,
        array $scope,
        bool $requireDsnPrefix,
        array $visited = []
    ): bool {
        if ($expr instanceof String_) {
            return $requireDsnPrefix
                ? preg_match('/charset\s*=\s*gb18030\b/i', $expr->value) === 1
                : strtolower(trim($expr->value)) === 'gb18030';
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            $fn = strtolower($expr->name->toString());
            $args = $this->safeArgs($expr);
            if (($fn === 'env' || $fn === 'config') && isset($args[1])) {
                return $this->exprSpecifyingGb18030($args[1]->value, $scope, $requireDsnPrefix, $visited);
            }
            if ($fn === 'sprintf' && isset($args[0])) {
                $combined = $this->resolveStringExpr($expr, $scope, $visited);

                return $requireDsnPrefix
                    ? preg_match('/charset\s*=\s*gb18030\b/i', $combined) === 1
                    : strtolower(trim($combined)) === 'gb18030';
            }
        }

        if ($expr instanceof Coalesce) {
            return $this->exprSpecifyingGb18030($expr->left, $scope, $requireDsnPrefix, $visited)
                || $this->exprSpecifyingGb18030($expr->right, $scope, $requireDsnPrefix, $visited);
        }

        if ($expr instanceof Ternary) {
            $trueBranch = $expr->if ?? $expr->cond;

            return $this->exprSpecifyingGb18030($trueBranch, $scope, $requireDsnPrefix, $visited)
                || $this->exprSpecifyingGb18030($expr->else, $scope, $requireDsnPrefix, $visited);
        }

        if ($expr instanceof InterpolatedString || $expr instanceof Concat) {
            $combined = $this->resolveStringExpr($expr, $scope, $visited);

            return $requireDsnPrefix
                ? preg_match('/charset\s*=\s*gb18030\b/i', $combined) === 1
                : strtolower(trim($combined)) === 'gb18030';
        }

        if ($expr instanceof Variable && is_string($expr->name) && !isset($visited[$expr->name])) {
            /** @var array<string, Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];
            if (isset($varExprs[$expr->name])) {
                $visited[$expr->name] = true;

                return $this->exprSpecifyingGb18030($varExprs[$expr->name], $scope, $requireDsnPrefix, $visited);
            }
        }

        return false;
    }

    /**
     * Resolves literal string fragments through Concat, InterpolatedString, sprintf, and $varExprs.
     *
     * @param array<string, mixed> $scope
     * @param array<string, bool> $visited
     */
    private function resolveStringExpr(Expr $expr, array $scope, array $visited = []): string
    {
        if ($expr instanceof String_) {
            return $expr->value;
        }

        if ($expr instanceof InterpolatedString) {
            $out = '';
            foreach ($expr->parts as $part) {
                if ($part instanceof Node\InterpolatedStringPart) {
                    $out .= $part->value;
                } elseif ($part instanceof Expr) {
                    $out .= $this->resolveStringExpr($part, $scope, $visited);
                }
            }

            return $out;
        }

        if ($expr instanceof Concat) {
            return $this->resolveStringExpr($expr->left, $scope, $visited)
                . $this->resolveStringExpr($expr->right, $scope, $visited);
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            $fn = strtolower($expr->name->toString());
            $args = $this->safeArgs($expr);
            if (($fn === 'env' || $fn === 'config') && isset($args[1])) {
                return $this->resolveStringExpr($args[1]->value, $scope, $visited);
            }
            if ($fn === 'sprintf' && isset($args[0]) && $args[0]->value instanceof String_) {
                $fmt = $args[0]->value->value;
                $idx = 1;
                $replaced = preg_replace_callback('/%[sd]/i', function () use (&$idx, $args, $scope, $visited): string {
                    $val = isset($args[$idx]) ? $this->resolveStringExpr($args[$idx]->value, $scope, $visited) : '';
                    $idx++;

                    return $val;
                }, $fmt);

                return is_string($replaced) ? $replaced : $fmt;
            }
        }

        if ($expr instanceof Variable && is_string($expr->name) && !isset($visited[$expr->name])) {
            /** @var array<string, Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];
            if (isset($varExprs[$expr->name])) {
                $visited[$expr->name] = true;

                return $this->resolveStringExpr($varExprs[$expr->name], $scope, $visited);
            }
        }

        return '';
    }

    /**
     * @return list<Node\Arg>
     */
    private function safeArgs(CallLike $call): array
    {
        if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
            return [];
        }

        $args = [];
        foreach ($call->getRawArgs() as $rawArg) {
            if ($rawArg instanceof Node\Arg) {
                $args[] = $rawArg;
            }
        }

        return $args;
    }

    /**
     * @return array<string, string>
     */
    private function resolvedMinVersions(ScanContext $context): array
    {
        $custom = $this->option($context, 'min_versions', []);
        if (!is_array($custom)) {
            return self::DEFAULT_MIN_SAFE_VERSIONS;
        }

        $merged = self::DEFAULT_MIN_SAFE_VERSIONS;
        foreach ($custom as $branch => $ver) {
            if (is_string($branch) && is_string($ver) && $ver !== '') {
                $merged[$branch] = $ver;
            }
        }

        return $merged;
    }

    private function isIniTruthy(string $value): bool
    {
        return in_array(strtolower(trim($value)), ['1', 'on', 'true', 'yes'], true);
    }

    private function findLineContaining(ScanTarget $target, string $needle): ?int
    {
        foreach ($target->lines() as $idx => $line) {
            if (str_contains($line, $needle)) {
                return $idx + 1;
            }
        }

        return null;
    }
}
