<?php

declare(strict_types=1);

namespace SentinelAudit\Collectors;

use SentinelAudit\Core\ScanTarget;

/**
 * Opt-in collector that runs `composer audit --format=json` and emits a composer-audit ScanTarget
 * for dependency CVE & abandoned-package rules. Supports injecting a custom runner for offline tests.
 */
final class ComposerAuditCollector
{
    private const DEFAULT_TIMEOUT_SECONDS = 60;
    private const MAX_OUTPUT_BYTES = 16777216;
    private const MAX_LOCK_BYTES = 10485760; // 10 MiB

    /** @var callable|null */
    private $runner;

    private ?string $composerBinary;

    private int $timeoutSeconds;

    public function __construct(?callable $runner = null, ?string $composerBinary = null, int $timeoutSeconds = self::DEFAULT_TIMEOUT_SECONDS)
    {
        $this->runner = $runner;
        $this->composerBinary = $composerBinary !== null && trim($composerBinary) !== '' ? trim($composerBinary) : null;
        $this->timeoutSeconds = max(1, $timeoutSeconds);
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
        $realInstalled = file_exists($installedPath) ? realpath($installedPath) : false;
        $hasInstalled = is_file($installedPath) && $realInstalled !== false && $realRoot !== false && $this->isPathWithin($realInstalled, $realRoot);

        if (!$hasLock && !$hasInstalled) {
            return [
                'targets' => [],
                'errors' => [
                    sprintf(
                        'Composer audit skipped: neither composer.lock nor vendor/composer/installed.json was found in %s.',
                        $rootDir
                    ),
                ],
            ];
        }

        $composerCmd = $this->resolveComposerCommand($resolvedRoot);
        if ($composerCmd === null) {
            if ($this->runner !== null) {
                $composerCmd = ['composer'];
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
        $lockContent = '';
        if ($hasLock && $realLock !== false && $realRoot !== false && $this->isPathWithin($realLock, $realRoot)) {
            $lockSize = @filesize($realLock);
            if ($lockSize !== false && $lockSize <= self::MAX_LOCK_BYTES) {
                $rawLock = @file_get_contents($realLock, false, null, 0, self::MAX_LOCK_BYTES);
                if (is_string($rawLock)) {
                    $lockContent = $rawLock;
                }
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
