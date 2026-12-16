<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\SecretsConfig;

use PhpParser\Node;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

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
    /**
     * Minimum patched version per active PHP minor branch (as of the Nov 19, 2026 security release).
     * Users can override or bump these in sentinel.json under rules.PHP_RUNTIME_CVE.options.min_versions
     * as new security releases (e.g. Dec 2026+) are published.
     *
     * @var array<string, string>
     */
    private const DEFAULT_MIN_SAFE_VERSIONS = [
        '8.2' => '8.2.36',
        '8.3' => '8.3.37',
        '8.4' => '8.4.28',
        '8.5' => '8.5.13',
        '8.6' => '8.6.0',
    ];

    /**
     * Structured PHP core CVE waves with per-branch first-fixed versions.
     *
     * @var list<array{
     *   id: string,
     *   name: string,
     *   cves: list<string>,
     *   severity: Severity,
     *   summary: string,
     *   fixed: array<string, string>
     * }>
     */
    private const ADVISORY_WAVES = [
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
            'severity' => Severity::Critical,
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
            'severity' => Severity::Critical,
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
            'severity' => Severity::High,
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
            'severity' => Severity::Critical,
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
        return 'Checks PHP runtime versions (local PHP, Laravel runtime, Dockerfiles, CI/Compose YAML, composer.json platform pins, live HTTP headers) and exploit-enabling configs (Nginx fastcgi_keep_conn, cgi.fix_pathinfo, partial php://input reads) against critical PHP CVEs (including PHP2Shell CVE-2026-109618/109619 and Nov 2026 phpAfterShell/FPM wave CVE-2026-126714/129289).';
    }

    public function category(): Category
    {
        return Category::SecretsConfig;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::Critical;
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

        return in_array($base, ['composer.json', 'php.ini', '.user.ini', '.php-version', '.tool-versions'], true);
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $minVersions = $this->resolvedMinVersions($context);

        if ($target->isPhpRuntime() || $target->isLaravelRuntime()) {
            return $this->analyzeRuntimeMetadata($target, $minVersions);
        }

        if ($target->isLive()) {
            return $this->analyzeLiveHeaders($target, $minVersions);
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

        if ($target->language === 'conf') {
            return $this->analyzeServerConf($target);
        }

        if ($target->language === 'ini' || $base === 'php.ini' || $base === '.user.ini') {
            return $this->analyzePhpIni($target);
        }

        if ($target->language === 'php') {
            return $this->analyzePhpInputPartialRead($target, $context);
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
        $version = is_string($php['version'] ?? null) ? $php['version'] : '';
        $sapi = is_string($php['sapi'] ?? null) ? strtolower($php['sapi']) : '';
        $ini = is_array($php['ini'] ?? null) ? $php['ini'] : [];

        $versionFindings = [];
        if ($version !== '') {
            $versionFindings = $this->evaluatePhpVersion(
                version: $version,
                sourceLabel: sprintf('Active PHP runtime (%s)', $sapi !== '' ? $sapi : 'php'),
                target: $target,
                line: null,
                snippet: sprintf('PHP %s (%s)', $version, $sapi !== '' ? $sapi : 'cli'),
                minVersions: $minVersions,
            );
            $findings = array_merge($findings, $versionFindings);
        }

        $isUnpatched = $versionFindings !== [];

        // Flag cgi.fix_pathinfo=1 on CGI SAPIs (CVE-2026-129538)
        if (str_contains($sapi, 'cgi') && $this->isIniTruthy((string) ($ini['cgi.fix_pathinfo'] ?? ''))) {
            $findings[] = $this->finding(
                target: $target,
                description: 'Active PHP-CGI runtime has cgi.fix_pathinfo=1 enabled, exposing CVE-2026-129538 (php-cgi out-of-bounds read/write) and pathinfo script-execution flaws.',
                remediation: 'Set `cgi.fix_pathinfo = 0` in php.ini and upgrade PHP to >= 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13.',
                snippet: 'cgi.fix_pathinfo=1 (SAPI: ' . $sapi . ')',
                severity: Severity::High,
                metadata: ['cves' => ['CVE-2026-129538']],
            );
        }

        // Only flag session.upload_progress.enabled on an unpatched runtime (where it acts as an active CVE-2026-109619/115560 trigger)
        if ($isUnpatched && $this->isIniTruthy((string) ($ini['session.upload_progress.enabled'] ?? ''))) {
            $findings[] = $this->finding(
                target: $target,
                description: sprintf('Unpatched PHP %s has session.upload_progress.enabled=On, leaving an active attack vector for CVE-2026-109619 (PHP2Shell) and CVE-2026-115560.', $version),
                remediation: 'Upgrade PHP immediately and set `session.upload_progress.enabled = 0` in php.ini as defense-in-depth.',
                snippet: 'session.upload_progress.enabled=1',
                severity: Severity::High,
                metadata: ['cves' => ['CVE-2026-109619', 'CVE-2026-115560']],
            );
        }

        return $findings;
    }

    /**
     * @param array<string, string> $minVersions
     * @return list<Finding>
     */
    private function analyzeLiveHeaders(ScanTarget $target, array $minVersions): array
    {
        $headers = $target->metadata['headers'] ?? [];
        if (!is_array($headers)) {
            return [];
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
                    if (isset($checked[$ver])) {
                        continue;
                    }
                    $checked[$ver] = true;
                    $findings = array_merge($findings, $this->evaluatePhpVersion(
                        version: $ver,
                        sourceLabel: sprintf('Live HTTP %s header', $hdrName),
                        target: $target,
                        line: null,
                        snippet: sprintf('%s: %s', $hdrName, $valStr),
                        minVersions: $minVersions,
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
                version: $ver,
                sourceLabel: sprintf('Dockerfile base image "%s"', $image),
                target: $target,
                line: $idx + 1,
                snippet: $trimmed,
                minVersions: $minVersions,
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
                        version: $ver,
                        sourceLabel: sprintf('Container image "%s"', $m[1]),
                        target: $target,
                        line: $idx + 1,
                        snippet: $trimmed,
                        minVersions: $minVersions,
                    ));
                }
                continue;
            }

            // GitHub Actions / CI php-version: '8.3.20' or EOL '8.1'
            if (preg_match('/^\s*php-version\s*:\s*[\'"]?(\d+\.\d+(?:\.\d+)?)[\'"]?/i', $lineText, $m) === 1) {
                $findings = array_merge($findings, $this->evaluatePhpVersion(
                    version: $m[1],
                    sourceLabel: 'CI workflow php-version',
                    target: $target,
                    line: $idx + 1,
                    snippet: $trimmed,
                    minVersions: $minVersions,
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
            $line = $this->findLineContaining($target, $platformPhp);
            $findings = array_merge($findings, $this->evaluatePhpVersion(
                version: $m[1],
                sourceLabel: 'composer.json config.platform.php',
                target: $target,
                line: $line,
                snippet: $line !== null ? $target->lineAt($line) : '"php": "' . $platformPhp . '"',
                minVersions: $minVersions,
            ));
        }

        // 2. require.php pinned to an exact vulnerable version ("8.3.12") OR targeting EOL (< 8.2) without allowing >= 8.2
        $requirePhp = $decoded['require']['php'] ?? null;
        if (is_string($requirePhp)) {
            $constraint = trim($requirePhp);
            $line = $this->findLineContaining($target, '"php"');

            // Exact pin: "8.3.20" or "=8.3.20"
            if (preg_match('/^=?(\d+\.\d+\.\d+)$/', $constraint, $exact) === 1) {
                $findings = array_merge($findings, $this->evaluatePhpVersion(
                    version: $exact[1],
                    sourceLabel: 'composer.json require.php exact pin',
                    target: $target,
                    line: $line,
                    snippet: $line !== null ? $target->lineAt($line) : '"php": "' . $constraint . '"',
                    minVersions: $minVersions,
                ));
            } elseif (
                // EOL constraint whose minimum is < 8.2 (e.g. ^7.4, ^8.0, ^8.1, ~8.1.0, 7.4.*, 8.1.*)
                preg_match('/^(?:[\^~]|>=?)?((?:5|7)\.\d+|8\.[01])(?:\.\d+|\.\*)?$/', $constraint, $eol) === 1
            ) {
                $findings = array_merge($findings, $this->evaluatePhpVersion(
                    version: $eol[1],
                    sourceLabel: sprintf('composer.json require.php ("%s")', $constraint),
                    target: $target,
                    line: $line,
                    snippet: $line !== null ? $target->lineAt($line) : '"php": "' . $constraint . '"',
                    minVersions: $minVersions,
                ));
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
                    version: $m[1],
                    sourceLabel: '.php-version',
                    target: $target,
                    line: $idx + 1,
                    snippet: $trimmed,
                    minVersions: $minVersions,
                ));
            } elseif ($base === '.tool-versions' && preg_match('/^php\s+(\d+\.\d+(?:\.\d+)?)/i', $trimmed, $m) === 1) {
                $findings = array_merge($findings, $this->evaluatePhpVersion(
                    version: $m[1],
                    sourceLabel: '.tool-versions',
                    target: $target,
                    line: $idx + 1,
                    snippet: $trimmed,
                    minVersions: $minVersions,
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
        foreach ($target->lines() as $idx => $lineText) {
            $trimmed = trim($lineText);
            if ($trimmed === '' || str_starts_with($trimmed, '#')) {
                continue;
            }

            if (preg_match('/\bfastcgi_keep_conn\s+on\b/i', $trimmed) === 1) {
                $findings[] = $this->finding(
                    target: $target,
                    description: 'Nginx directive `fastcgi_keep_conn on;` keeps persistent PHP-FPM connections open, which is the primary prerequisite for CVE-2026-129289 (PHP-FPM FastCGI request smuggling, CVSS 9.2) on unpatched PHP (< 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13).',
                    remediation: 'Set `fastcgi_keep_conn off;` in Nginx and upgrade PHP-FPM to >= 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13 (or 8.6.0+).',
                    line: $idx + 1,
                    snippet: $trimmed,
                    severity: Severity::High,
                    metadata: ['cves' => ['CVE-2026-129289']],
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
        foreach ($target->lines() as $idx => $lineText) {
            $trimmed = trim($lineText);
            if ($trimmed === '' || str_starts_with($trimmed, ';') || str_starts_with($trimmed, '#')) {
                continue;
            }

            if (preg_match('/^cgi\.fix_pathinfo\s*=\s*(1|on|true)\b/i', $trimmed) === 1) {
                $findings[] = $this->finding(
                    target: $target,
                    description: 'PHP INI explicitly enables `cgi.fix_pathinfo=1`, exposing CVE-2026-129538 (php-cgi out-of-bounds read/write) and pathinfo script-execution vulnerabilities.',
                    remediation: 'Set `cgi.fix_pathinfo = 0` and ensure PHP is upgraded to >= 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13.',
                    line: $idx + 1,
                    snippet: $trimmed,
                    severity: Severity::High,
                    metadata: ['cves' => ['CVE-2026-129538']],
                );
            }

            if (preg_match('/^session\.upload_progress\.enabled\s*=\s*(1|on|true)\b/i', $trimmed) === 1) {
                $findings[] = $this->finding(
                    target: $target,
                    description: 'PHP INI explicitly enables `session.upload_progress.enabled=On`, which expands the attack surface for CVE-2026-109619 (PHP2Shell) and CVE-2026-115560 (session serializer mismatch).',
                    remediation: 'Set `session.upload_progress.enabled = 0` unless upload progress tracking is strictly required, and upgrade PHP to >= 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13.',
                    line: $idx + 1,
                    snippet: $trimmed,
                    severity: Severity::Medium,
                    metadata: ['cves' => ['CVE-2026-109619', 'CVE-2026-115560']],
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
                    $args = $assign->expr->getArgs();
                    if (isset($args[0]) && $args[0]->value instanceof String_ && strtolower($args[0]->value->value) === 'php://input') {
                        $inputHandles[$assign->var->name] = $assign->getStartLine();
                    }
                }
            }

            if ($inputHandles === []) {
                continue;
            }

            // Check if the scope drains the handle completely (feof / stream_get_contents / stream_copy_to_stream)
            $drainsStream = false;
            $partialReadLine = null;
            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                if (!$call->name instanceof Name) {
                    continue;
                }
                $fn = strtolower($call->name->toString());
                $args = $call->getArgs();
                if ($args === [] || !$args[0]->value instanceof Variable || !is_string($args[0]->value->name)) {
                    continue;
                }
                $varName = $args[0]->value->name;
                if (!isset($inputHandles[$varName])) {
                    continue;
                }

                if (in_array($fn, ['feof', 'stream_get_contents', 'stream_copy_to_stream'], true)) {
                    $drainsStream = true;
                } elseif (in_array($fn, ['fread', 'fgets', 'fgetc'], true)) {
                    $partialReadLine ??= $call->getStartLine();
                }
            }

            if ($partialReadLine !== null && !$drainsStream) {
                $findings[] = $this->finding(
                    target: $target,
                    description: 'Code opens `php://input` with fopen() and performs a partial read (fread/fgets) without draining to EOF — the application trigger for CVE-2026-129289 (PHP-FPM FastCGI request smuggling on PHP < 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13 with persistent FastCGI connections).',
                    remediation: 'Read the full request body (`file_get_contents("php://input")` or drain with `while (!feof($h)) { fread($h, 8192); }`), disable `fastcgi_keep_conn`, and upgrade PHP to >= 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13.',
                    line: $partialReadLine,
                    snippet: $target->lineAt($partialReadLine),
                    severity: Severity::High,
                    metadata: ['cves' => ['CVE-2026-129289']],
                );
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
        array $minVersions,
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
            $cves = ['CVE-2026-109618', 'CVE-2026-109619', 'CVE-2026-126714', 'CVE-2026-129289', 'CVE-2024-4577'];

            return [$this->finding(
                target: $target,
                description: sprintf(
                    '%s uses End-of-Life PHP %s, which no longer receives upstream security fixes and is vulnerable to critical RCE flaws including PHP2Shell (CVE-2026-109618, CVE-2026-109619), phpAfterShell (CVE-2026-126714), PHP-FPM request smuggling (CVE-2026-129289), and CVE-2024-4577.',
                    $sourceLabel,
                    $version
                ),
                remediation: 'Upgrade to a supported, patched PHP release: >= 8.2.36, >= 8.3.37, >= 8.4.28, >= 8.5.13, or >= 8.6.0.',
                line: $line,
                snippet: $snippet,
                severity: Severity::Critical,
                metadata: [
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
        $highestSeverity = Severity::High;

        foreach (self::ADVISORY_WAVES as $wave) {
            $fixedInBranch = $wave['fixed'][$branch] ?? null;
            if ($fixedInBranch !== null && version_compare($fullVersion, $fixedInBranch, '<')) {
                $matchedWaves[] = $wave['name'];
                $matchedCves = array_merge($matchedCves, $wave['cves']);
                if ($wave['severity'] === Severity::Critical) {
                    $highestSeverity = Severity::Critical;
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
            target: $target,
            description: $detail,
            remediation: sprintf('Upgrade PHP %s to >= %s (and restart PHP-FPM / web server workers so patched binaries load).', $branch, $targetVersion),
            line: $line,
            snippet: $snippet,
            severity: $matchedCves !== [] ? $highestSeverity : Severity::High,
            metadata: [
                'php_version' => $fullVersion,
                'branch' => $branch,
                'min_safe_version' => $targetVersion,
                'cves' => $matchedCves,
            ],
        )];
    }

    /**
     * Extracts a PHP version from Docker image references such as:
     *   php:8.3.20-fpm, serversideup/php:8.2.34-fpm-nginx, dunglas/frankenphp:1-php8.4.20, php:8.1-cli
     */
    private function extractPhpVersionFromDockerImage(string $image): ?string
    {
        $lower = strtolower($image);
        if (!str_contains($lower, 'php')) {
            return null;
        }
        if (!str_contains($lower, ':')) {
            return null;
        }

        [$repo, $tag] = explode(':', $lower, 2);
        // Strip digest @sha256:...
        if (str_contains($tag, '@')) {
            $tag = substr($tag, 0, (int) strpos($tag, '@'));
        }

        // frankenphp:1.3-php8.4.20 or similar phpX.Y.Z tag suffix
        if (preg_match('/php[-_]?(\d+\.\d+(?:\.\d+)?)/', $tag, $m) === 1) {
            return $m[1];
        }

        // Standard php:8.3.20-fpm, serversideup/php:8.2.34-fpm-nginx, laravelsail/php83-composer (no colon version)
        if (preg_match('/(?:^|\/)php$/', $repo) === 1 && preg_match('/^(\d+\.\d+(?:\.\d+)?)(?:$|-)/', $tag, $m) === 1) {
            return $m[1];
        }

        return null;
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
