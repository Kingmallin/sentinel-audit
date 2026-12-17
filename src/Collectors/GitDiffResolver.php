<?php

declare(strict_types=1);

namespace SentinelAudit\Collectors;

use SentinelAudit\Config\Config;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\TargetType;
use SentinelAudit\Parsers\LanguageDetector;

/**
 * Resolves changed and untracked files in a Git repository safely via proc_open() argv arrays
 * (zero shell interpolation) and supports building ScanTargets relative to the repository root.
 */
final class GitDiffResolver
{
    private const DEFAULT_TIMEOUT_SECONDS = 30;
    private const MAX_OUTPUT_BYTES = 16777216;

    /** @var callable|null */
    private $runner;

    private LanguageDetector $detector;

    private int $timeoutSeconds;

    public function __construct(?callable $runner = null, ?LanguageDetector $detector = null, int $timeoutSeconds = self::DEFAULT_TIMEOUT_SECONDS)
    {
        $this->runner = $runner;
        $this->detector = $detector ?? new LanguageDetector();
        $this->timeoutSeconds = max(1, $timeoutSeconds);
    }

    /**
     * Resolve changed files in a git repository.
     *
     * @return array{repoRoot: string, files: list<string>}
     */
    public function resolve(string $workingDir, bool $includeWorkingTree = true, ?string $sinceRef = null): array
    {
        if ($sinceRef !== null) {
            $sinceRef = trim($sinceRef);
            $this->validateRef($sinceRef);
        }

        $dir = is_file($workingDir) ? dirname($workingDir) : $workingDir;
        if (!is_dir($dir)) {
            throw new \RuntimeException(sprintf('Git working directory does not exist: %s', $workingDir));
        }

        // Resolve to absolute path before running git with a safe CWD outside the repository
        $resolvedDir = realpath($dir);
        if ($resolvedDir !== false) {
            $dir = $resolvedDir;
        }

        $gitBinary = $this->resolveGitBinary($dir);
        $topLevel = $this->runGit(array_merge($this->baseGitArgs($dir, $gitBinary), ['rev-parse', '--show-toplevel']), $dir);
        if ($topLevel['exitCode'] !== 0 || trim($topLevel['stdout']) === '') {
            $detail = trim($topLevel['stderr']);
            throw new \RuntimeException(sprintf(
                'Unable to resolve git repository root for "%s": %s',
                $workingDir,
                $detail !== '' ? $detail : 'not a git repository'
            ));
        }

        $rawRoot = trim($topLevel['stdout']);
        $realRepoRoot = realpath($rawRoot);
        $repoRoot = $realRepoRoot !== false ? $realRepoRoot : rtrim($rawRoot, "/\\");
        $gitBinary = $this->resolveGitBinary($repoRoot);

        $relativePaths = [];

        if ($sinceRef !== null) {
            $rangeDiff = $this->runGit(array_merge($this->baseGitArgs($repoRoot, $gitBinary), [
                '-c',
                'diff.relative=false',
                'diff',
                '--no-ext-diff',
                '--no-textconv',
                '--name-only',
                '-z',
                '--diff-filter=ACMRTUXB',
                $sinceRef . '...HEAD',
                '--',
            ]), $repoRoot);

            if ($rangeDiff['exitCode'] !== 0) {
                // Fallback to two-dot diff for shallow clones without a common merge base
                $rangeDiff = $this->runGit(array_merge($this->baseGitArgs($repoRoot, $gitBinary), [
                    '-c',
                    'diff.relative=false',
                    'diff',
                    '--no-ext-diff',
                    '--no-textconv',
                    '--name-only',
                    '-z',
                    '--diff-filter=ACMRTUXB',
                    $sinceRef . '..HEAD',
                    '--',
                ]), $repoRoot);
            }

            if ($rangeDiff['exitCode'] !== 0) {
                $detail = trim($rangeDiff['stderr']);
                throw new \RuntimeException(sprintf(
                    'Git diff against "%s" failed: %s',
                    $sinceRef,
                    $detail !== '' ? $detail : 'unknown git error'
                ));
            }

            $relativePaths = array_merge($relativePaths, $this->parseNullDelimited($rangeDiff['stdout']));
        }

        if ($includeWorkingTree) {
            $headDiff = $this->runGit(array_merge($this->baseGitArgs($repoRoot, $gitBinary), [
                '-c',
                'diff.relative=false',
                'diff',
                '--no-ext-diff',
                '--no-textconv',
                '--name-only',
                '-z',
                '--diff-filter=ACMRTUXB',
                'HEAD',
                '--',
            ]), $repoRoot);

            if ($headDiff['exitCode'] === 0) {
                $relativePaths = array_merge($relativePaths, $this->parseNullDelimited($headDiff['stdout']));
            } else {
                // Unborn HEAD fallback: union staged (--cached) and unstaged changes
                $cachedDiff = $this->runGit(array_merge($this->baseGitArgs($repoRoot, $gitBinary), [
                    '-c',
                    'diff.relative=false',
                    'diff',
                    '--no-ext-diff',
                    '--no-textconv',
                    '--cached',
                    '--name-only',
                    '-z',
                    '--diff-filter=ACMRTUXB',
                    '--',
                ]), $repoRoot);
                if ($cachedDiff['exitCode'] === 0) {
                    $relativePaths = array_merge($relativePaths, $this->parseNullDelimited($cachedDiff['stdout']));
                }

                $unstagedDiff = $this->runGit(array_merge($this->baseGitArgs($repoRoot, $gitBinary), [
                    '-c',
                    'diff.relative=false',
                    'diff',
                    '--no-ext-diff',
                    '--no-textconv',
                    '--name-only',
                    '-z',
                    '--diff-filter=ACMRTUXB',
                    '--',
                ]), $repoRoot);
                if ($unstagedDiff['exitCode'] === 0) {
                    $relativePaths = array_merge($relativePaths, $this->parseNullDelimited($unstagedDiff['stdout']));
                }
            }

            $untracked = $this->runGit(array_merge($this->baseGitArgs($repoRoot, $gitBinary), [
                'ls-files',
                '--others',
                '--exclude-standard',
                '-z',
            ]), $repoRoot);
            if ($untracked['exitCode'] === 0) {
                $relativePaths = array_merge($relativePaths, $this->parseNullDelimited($untracked['stdout']));
            }
        }

        $files = [];
        $seen = [];
        foreach ($relativePaths as $rel) {
            $cleanRel = ltrim(str_replace('\\', '/', $rel), '/');
            if ($cleanRel === '') {
                continue;
            }
            $abs = $repoRoot . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $cleanRel);
            if (!is_file($abs)) {
                continue;
            }
            $real = realpath($abs);
            if ($real === false) {
                continue;
            }
            if ($realRepoRoot !== false && !$this->isWithinRoot($real, $realRepoRoot)) {
                continue;
            }
            if (!isset($seen[$real])) {
                $seen[$real] = true;
                $files[] = $real;
            }
        }

        sort($files, SORT_STRING);

        return [
            'repoRoot' => $repoRoot,
            'files' => $files,
        ];
    }

    /**
     * Checks whether a file path is a PHP runtime, dependency, or server/infrastructure config file.
     */
    public static function isRuntimeOrInfraFile(string $path): bool
    {
        $base = strtolower(basename(str_replace('\\', '/', $path)));
        if ($base === '') {
            return false;
        }

        if (in_array($base, [
            'composer.json',
            'composer.lock',
            '.php-version',
            '.tool-versions',
            'php.ini',
            '.user.ini',
            '.htaccess',
        ], true)) {
            return true;
        }

        return str_starts_with($base, 'dockerfile')
            || str_ends_with($base, '.dockerfile')
            || str_ends_with($base, '.yml')
            || str_ends_with($base, '.yaml')
            || str_ends_with($base, '.conf');
    }

    /**
     * Builds ScanTargets for an explicit list of absolute file paths relative to $repoRoot.
     *
     * @param list<string> $absoluteFiles
     * @return array{targets: list<ScanTarget>, errors: list<string>}
     */
    public function collectTargets(string $repoRoot, array $absoluteFiles, Config $config, bool $applyExcludes = true): array
    {
        $targets = [];
        $errors = [];
        $seen = [];
        $realRoot = realpath($repoRoot);
        $normRoot = rtrim(str_replace('\\', '/', $realRoot !== false ? $realRoot : $repoRoot), '/');

        foreach ($absoluteFiles as $filePath) {
            if (!is_file($filePath)) {
                continue;
            }

            $real = realpath($filePath);
            if ($real === false) {
                continue;
            }
            if ($realRoot !== false && !$this->isWithinRoot($real, $realRoot)) {
                continue;
            }
            if (isset($seen[$real])) {
                continue;
            }
            $seen[$real] = true;

            $relative = $this->relativePath($real, $normRoot);
            if ($applyExcludes && $config->isPathExcluded($relative)) {
                continue;
            }

            $target = $this->buildFileTarget($real, $relative, $config);
            if ($target !== null) {
                $targets[] = $target;
            }
        }

        return [
            'targets' => $targets,
            'errors' => $errors,
        ];
    }

    private function validateRef(string $ref): void
    {
        if (
            $ref === ''
            || str_starts_with($ref, '-')
            || preg_match('/^[A-Za-z0-9._\/~^@{}:-]+$/', $ref) !== 1
        ) {
            throw new \InvalidArgumentException(sprintf(
                'Invalid git ref "%s". Refs must not start with "-" and may only contain [A-Za-z0-9._/~^@{}:-].',
                $ref
            ));
        }
    }

    /**
     * @return list<string>
     */
    private function baseGitArgs(string $dir, ?string $gitBinary = null): array
    {
        $hooksNull = DIRECTORY_SEPARATOR === '\\' ? 'NUL' : '/dev/null';

        return [
            $gitBinary ?? $this->resolveGitBinary($dir),
            '--no-pager',
            '-c',
            'core.fsmonitor=false',
            '-c',
            'core.hooksPath=' . $hooksNull,
            '-C',
            $dir,
        ];
    }

    /**
     * Resolves a trusted `git` executable from absolute PATH entries outside $untrustedDir.
     * Never invokes a bare `git` name on Windows or a repository-local executable.
     */
    private function resolveGitBinary(string $untrustedDir, ?bool $isWindowsOverride = null, ?string $pathEnvOverride = null): string
    {
        $isWindows = $isWindowsOverride ?? (DIRECTORY_SEPARATOR === '\\');
        $realUntrusted = realpath($untrustedDir);
        $pathEnv = $pathEnvOverride ?? getenv('PATH');

        if (is_string($pathEnv) && $pathEnv !== '') {
            $candidates = $isWindows ? ['git.exe'] : ['git'];

            foreach (explode(PATH_SEPARATOR, $pathEnv) as $entry) {
                $entry = trim($entry, " \t\"'");
                if ($entry === '' || $entry === '.' || !$this->isAbsolutePath($entry) || !is_dir($entry)) {
                    continue;
                }

                $realEntry = realpath($entry);
                if ($realEntry === false) {
                    continue;
                }

                if ($realUntrusted !== false && $this->isWithinRoot($realEntry, $realUntrusted)) {
                    continue;
                }

                foreach ($candidates as $name) {
                    $full = rtrim($realEntry, '/\\') . DIRECTORY_SEPARATOR . $name;
                    if (!is_file($full) || (!$isWindows && !is_executable($full))) {
                        continue;
                    }
                    $realFull = realpath($full);
                    if ($realFull === false) {
                        continue;
                    }
                    if ($realUntrusted !== false && $this->isWithinRoot($realFull, $realUntrusted)) {
                        continue;
                    }

                    return $realFull;
                }
            }
        }

        if ($this->runner !== null) {
            return 'git';
        }

        throw new \RuntimeException('Failed to locate a trusted "git" executable on PATH.');
    }

    private function isAbsolutePath(string $path): bool
    {
        return str_starts_with($path, '/')
            || str_starts_with($path, '\\')
            || (strlen($path) >= 3 && ctype_alpha($path[0]) && $path[1] === ':' && ($path[2] === '/' || $path[2] === '\\'));
    }

    private function resolveSafeWorkingDir(?string $untrustedDir): string
    {
        $realUntrusted = $untrustedDir !== null ? realpath($untrustedDir) : false;
        $candidates = [
            sys_get_temp_dir(),
            dirname(__DIR__, 2),
        ];

        foreach ($candidates as $candidate) {
            if (!is_string($candidate) || $candidate === '' || !is_dir($candidate)) {
                continue;
            }
            $realCandidate = realpath($candidate);
            if ($realCandidate === false) {
                continue;
            }
            if ($realUntrusted === false || !$this->isWithinRoot($realCandidate, $realUntrusted)) {
                return $realCandidate;
            }
        }

        return sys_get_temp_dir();
    }

    private function isWithinRoot(string $realPath, string $realRoot): bool
    {
        $normPath = str_replace('\\', '/', $realPath);
        $normRoot = rtrim(str_replace('\\', '/', $realRoot), '/');

        if (DIRECTORY_SEPARATOR === '\\') {
            $normPath = strtolower($normPath);
            $normRoot = strtolower($normRoot);
        }

        if ($normRoot === '') {
            return str_starts_with($normPath, '/');
        }

        return $normPath === $normRoot || str_starts_with($normPath, $normRoot . '/');
    }

    /**
     * @param list<string> $command
     * @return array{exitCode: int, stdout: string, stderr: string}
     */
    private function runGit(array $command, ?string $untrustedDir = null): array
    {
        if ($this->runner !== null) {
            $result = ($this->runner)($command);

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
            throw new \RuntimeException('Failed to allocate temporary files for git process I/O.');
        }

        $descriptors = [
            0 => ['pipe', 'r'],
            1 => $stdoutFile,
            2 => $stderrFile,
        ];

        $safeWorkingDir = $this->resolveSafeWorkingDir($untrustedDir);

        try {
            $process = @proc_open($command, $descriptors, $pipes, $safeWorkingDir);
            if (!is_resource($process)) {
                throw new \RuntimeException('Failed to execute git process. Ensure git is installed and available on PATH.');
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
                    'stderr' => sprintf('Git command timed out after %d seconds.', $this->timeoutSeconds),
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

    /**
     * @return list<string>
     */
    private function parseNullDelimited(string $output): array
    {
        if ($output === '') {
            return [];
        }

        $items = [];
        foreach (explode("\0", $output) as $entry) {
            if ($entry !== '') {
                $items[] = $entry;
            }
        }

        return $items;
    }

    private function buildFileTarget(string $absolutePath, string $relativePath, Config $config): ?ScanTarget
    {
        $detected = $this->detector->detect($relativePath);
        if ($detected === null) {
            return null;
        }

        if (!$config->includeCompiled && $detected['targetType'] === TargetType::compiledAsset()) {
            return null;
        }

        $size = @filesize($absolutePath);
        $lowerBase = strtolower(basename($relativePath));

        $isMetadataOnlyArtifact = str_ends_with($lowerBase, '.sqlite')
            || str_ends_with($lowerBase, '.sqlite3')
            || $detected['language'] === 'sourcemap';

        if ($isMetadataOnlyArtifact) {
            return new ScanTarget(
                $absolutePath,
                $relativePath,
                $detected['targetType'],
                $detected['language'],
                '',
                ['size' => $size ?: 0]
            );
        }

        $effectiveMaxBytes = in_array($lowerBase, ['composer.lock', 'package-lock.json'], true)
            ? max($config->maxFileSizeBytes, 10485760)
            : $config->maxFileSizeBytes;

        if ($size === false || $size > $effectiveMaxBytes) {
            return null;
        }

        $content = @file_get_contents($absolutePath);
        if ($content === false || str_contains($content, "\0")) {
            return null;
        }

        $language = $detected['language'];
        if ($language === 'html' && preg_match('/<\?(?:php\b|=)/i', $content) === 1) {
            $language = 'php';
        }

        return new ScanTarget(
            $absolutePath,
            $relativePath,
            $detected['targetType'],
            $language,
            $content,
            ['size' => strlen($content)]
        );
    }

    private function relativePath(string $absolutePath, string $normRoot): string
    {
        $normAbs = str_replace('\\', '/', $absolutePath);

        if ($normAbs === $normRoot) {
            return basename($normAbs);
        }

        if (str_starts_with($normAbs, $normRoot . '/')) {
            return substr($normAbs, strlen($normRoot) + 1);
        }

        return $normAbs;
    }
}
