#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Builds a standalone, zero-dependency-conflict PHP 7.4+ sentinel-audit.phar archive.
 *
 * Usage:
 *   php -d phar.readonly=0 scripts/build-phar.php
 *   php -d phar.readonly=0 scripts/build-phar.php --output=/path/to/sentinel-audit.phar
 *   php -d phar.readonly=0 scripts/build-phar.php --output=/tmp/test.phar --reuse-vendor
 */

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "This build script must be executed from the command line.\n");
    exit(1);
}

$repoRoot = dirname(__DIR__);
$outputPath = $repoRoot . DIRECTORY_SEPARATOR . 'build' . DIRECTORY_SEPARATOR . 'sentinel-audit.phar';
$reuseVendor = false;

$args = array_slice($argv, 1);
for ($i = 0, $count = count($args); $i < $count; $i++) {
    $arg = $args[$i];
    if ($arg === '-h' || $arg === '--help') {
        echo "Usage: php -d phar.readonly=0 scripts/build-phar.php [--output=<path>] [--reuse-vendor]\n";
        echo "\nOptions:\n";
        echo "  -o, --output=<path>  Destination .phar file path (default: build/sentinel-audit.phar)\n";
        echo "  --reuse-vendor       Copy existing local vendor/ without network Composer install (offline/test use only)\n";
        echo "  -h, --help           Show this help message\n";
        exit(0);
    }

    if ($arg === '--reuse-vendor') {
        $reuseVendor = true;
        continue;
    }

    if (strpos($arg, '--output=') === 0) {
        $outputPath = substr($arg, 9);
        continue;
    }

    if ($arg === '--output' || $arg === '-o') {
        if (!isset($args[$i + 1]) || trim($args[$i + 1]) === '') {
            fwrite(STDERR, "Error: {$arg} requires a file path argument.\n");
            exit(1);
        }
        $outputPath = $args[++$i];
        continue;
    }

    fwrite(STDERR, "Error: Unknown argument \"{$arg}\". Use --help for usage.\n");
    exit(1);
}

$outputPath = trim($outputPath);
if ($outputPath === '' || strtolower(substr($outputPath, -5)) !== '.phar') {
    fwrite(STDERR, "Error: Output path must end with \".phar\" (got \"{$outputPath}\").\n");
    exit(1);
}

if (!class_exists('Phar')) {
    fwrite(STDERR, "Error: The PHP Phar extension is not available in this PHP binary.\n");
    exit(1);
}

$pharReadonly = ini_get('phar.readonly');
if ($pharReadonly === '1' || strtolower((string) $pharReadonly) === 'on' || strtolower((string) $pharReadonly) === 'true') {
    fwrite(STDERR, "Error: phar.readonly is enabled in your PHP configuration.\n");
    fwrite(STDERR, "Re-run with:\n");
    fwrite(STDERR, "  php -d phar.readonly=0 scripts/build-phar.php\n");
    exit(1);
}

/**
 * Recursively copies a directory tree (skipping VCS metadata, directory symlinks, and excluded top-level entries).
 *
 * @param list<string> $skipTopLevel
 */
function copyDirectoryRecursive(string $source, string $destination, array $skipTopLevel = []): void
{
    if (!is_dir($source)) {
        throw new RuntimeException("Source directory does not exist: {$source}");
    }

    if (!is_dir($destination) && !@mkdir($destination, 0775, true) && !is_dir($destination)) {
        throw new RuntimeException("Unable to create directory: {$destination}");
    }

    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($source, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::SELF_FIRST
    );

    /** @var SplFileInfo $item */
    foreach ($iterator as $item) {
        $rel = substr($item->getPathname(), strlen($source) + 1);
        $normRel = str_replace('\\', '/', $rel);
        if ($skipTopLevel !== []) {
            $slashPos = strpos($normRel, '/');
            $firstSeg = $slashPos !== false ? substr($normRel, 0, $slashPos) : $normRel;
            if (in_array($firstSeg, $skipTopLevel, true)) {
                continue;
            }
        }
        if (
            $normRel === '.git'
            || strpos($normRel, '.git/') === 0
            || strpos($normRel, '/.git/') !== false
            || substr($normRel, -5) === '/.git'
        ) {
            continue;
        }
        if ($item->isLink() && $item->isDir()) {
            continue;
        }

        $target = $destination . DIRECTORY_SEPARATOR . $rel;

        if ($item->isDir()) {
            if (!is_dir($target) && !@mkdir($target, 0775, true) && !is_dir($target)) {
                throw new RuntimeException("Unable to create directory: {$target}");
            }
        } elseif ($item->isFile()) {
            $parent = dirname($target);
            if (!is_dir($parent) && !@mkdir($parent, 0775, true) && !is_dir($parent)) {
                throw new RuntimeException("Unable to create directory: {$parent}");
            }
            if (!@copy($item->getPathname(), $target)) {
                throw new RuntimeException("Unable to copy {$item->getPathname()} to {$target}");
            }
        }
    }
}

/**
 * Recursively deletes a temporary directory.
 */
function removeDirectoryRecursive(string $dir): void
{
    if (!is_dir($dir)) {
        return;
    }

    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );

    /** @var SplFileInfo $item */
    foreach ($iterator as $item) {
        $path = $item->getPathname();
        if ($item->isLink() || $item->isFile()) {
            @unlink($path);
        } elseif ($item->isDir()) {
            @rmdir($path);
        }
    }

    @rmdir($dir);
}

/**
 * Resolves the Composer command array for running `composer install`.
 *
 * @return list<string>
 */
function resolveComposerCommand(): array
{
    $envComposer = getenv('COMPOSER_BIN');
    if (is_string($envComposer) && trim($envComposer) !== '') {
        $bin = trim($envComposer);
        if (strtolower(substr($bin, -5)) === '.phar') {
            return [PHP_BINARY, $bin];
        }

        return [$bin];
    }

    $isWindows = DIRECTORY_SEPARATOR === '\\';
    $candidates = $isWindows
        ? ['composer.phar', 'composer.bat', 'composer.cmd', 'composer.exe', 'composer']
        : ['composer', 'composer.phar'];

    $pathEnv = getenv('PATH');
    if (is_string($pathEnv) && $pathEnv !== '') {
        foreach (explode(PATH_SEPARATOR, $pathEnv) as $dir) {
            $dir = trim($dir);
            if ($dir === '') {
                continue;
            }
            foreach ($candidates as $name) {
                $full = rtrim($dir, '/\\') . DIRECTORY_SEPARATOR . $name;
                if (is_file($full) && ($isWindows || is_executable($full) || strtolower(substr($name, -5)) === '.phar')) {
                    if (strtolower(substr($name, -5)) === '.phar') {
                        return [PHP_BINARY, $full];
                    }

                    return [$full];
                }
            }
        }
    }

    return ['composer'];
}

/**
 * Runs a subprocess and throws on non-zero exit code.
 *
 * @param list<string> $command
 */
function runProcess(array $command, string $workingDir): void
{
    $descriptors = [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];

    $process = @proc_open($command, $descriptors, $pipes, $workingDir);
    if (!is_resource($process)) {
        throw new RuntimeException('Failed to execute command: ' . implode(' ', $command));
    }

    fclose($pipes[0]);
    $stdout = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    $stderr = stream_get_contents($pipes[2]);
    fclose($pipes[2]);

    $exitCode = proc_close($process);
    if ($exitCode !== 0) {
        $details = trim((string) $stderr . "\n" . (string) $stdout);
        throw new RuntimeException(
            sprintf("Command failed with exit code %d: %s\n%s", $exitCode, implode(' ', $command), $details)
        );
    }
}

$stagingDir = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'sentinel-audit-phar-' . bin2hex(random_bytes(6));

try {
    if (!@mkdir($stagingDir, 0775, true) && !is_dir($stagingDir)) {
        throw new RuntimeException("Unable to create staging directory: {$stagingDir}");
    }

    echo "Staging clean PHP 7.4+ PHAR build in {$stagingDir}...\n";

    // 1. Copy runtime directories
    foreach (['src', 'bin', 'config'] as $dir) {
        copyDirectoryRecursive(
            $repoRoot . DIRECTORY_SEPARATOR . $dir,
            $stagingDir . DIRECTORY_SEPARATOR . $dir
        );
    }

    // Copy docs/vulnerabilities/ for `explain` command inside PHAR
    copyDirectoryRecursive(
        $repoRoot . DIRECTORY_SEPARATOR . 'docs' . DIRECTORY_SEPARATOR . 'vulnerabilities',
        $stagingDir . DIRECTORY_SEPARATOR . 'docs' . DIRECTORY_SEPARATOR . 'vulnerabilities'
    );

    // Copy top-level distribution files
    foreach (['LEGAL.md', 'LICENSE', 'composer.json'] as $file) {
        $srcFile = $repoRoot . DIRECTORY_SEPARATOR . $file;
        if (!is_file($srcFile)) {
            throw new RuntimeException("Required distribution file missing: {$srcFile}");
        }
        if (!@copy($srcFile, $stagingDir . DIRECTORY_SEPARATOR . $file)) {
            throw new RuntimeException("Unable to copy {$file} into staging directory.");
        }
    }

    // 2. Strip leading shebang from staged bin/sentinel-audit so `require` from the PHAR stub
    //    never prints `#!/usr/bin/env php` to STDOUT.
    $stagedBin = $stagingDir . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'sentinel-audit';
    if (!is_file($stagedBin)) {
        throw new RuntimeException('Staged bin/sentinel-audit not found.');
    }
    $binContent = (string) file_get_contents($stagedBin);
    $strippedBin = preg_replace('/^#![^\r\n]*\r?\n/', '', $binContent);
    file_put_contents($stagedBin, is_string($strippedBin) ? $strippedBin : $binContent);

    if ($reuseVendor) {
        // Offline/local test mode: reuse existing repo vendor/ (runtime deps + autoloader) with zero network calls.
        $repoVendor = $repoRoot . DIRECTORY_SEPARATOR . 'vendor';
        if (!is_dir($repoVendor) || !is_file($repoVendor . DIRECTORY_SEPARATOR . 'autoload.php')) {
            throw new RuntimeException(
                "Cannot use --reuse-vendor: {$repoVendor}/autoload.php was not found. Run \"composer install\" first."
            );
        }
        echo "Reusing local vendor/ directory (--reuse-vendor; offline test mode)...\n";
        copyDirectoryRecursive($repoVendor, $stagingDir . DIRECTORY_SEPARATOR . 'vendor', ['bin']);
    } else {
        // 3. Pin staging composer.json platform to PHP 7.4.33 and drop dev dependencies so bundled
        //    vendor/ contains strictly PHP 7.4-compatible packages even when built on PHP 8.x.
        $stagedComposerPath = $stagingDir . DIRECTORY_SEPARATOR . 'composer.json';
        $composerData = json_decode((string) file_get_contents($stagedComposerPath), true);
        if (!is_array($composerData)) {
            throw new RuntimeException('Failed to decode composer.json.');
        }

        unset($composerData['require-dev'], $composerData['autoload-dev'], $composerData['scripts']);
        if (!isset($composerData['config']) || !is_array($composerData['config'])) {
            $composerData['config'] = [];
        }
        if (!isset($composerData['config']['platform']) || !is_array($composerData['config']['platform'])) {
            $composerData['config']['platform'] = [];
        }
        $composerData['config']['platform']['php'] = '7.4.33';

        file_put_contents(
            $stagedComposerPath,
            json_encode($composerData, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n"
        );

        // 4. Install strictly PHP 7.4-compatible production dependencies with authoritative classmap
        echo "Installing PHP 7.4.33-compatible production dependencies via Composer...\n";
        $composerCmd = array_merge(resolveComposerCommand(), [
            'install',
            '--no-dev',
            '--prefer-dist',
            '--optimize-autoloader',
            '--classmap-authoritative',
            '--no-interaction',
            '--no-scripts',
            '--no-progress',
        ]);
        runProcess($composerCmd, $stagingDir);

        // Remove staging composer.lock (not needed inside runtime PHAR)
        $stagedLock = $stagingDir . DIRECTORY_SEPARATOR . 'composer.lock';
        if (is_file($stagedLock)) {
            @unlink($stagedLock);
        }
    }

    // 5. Prepare output directory and remove previous PHAR if present
    $outputDir = dirname($outputPath);
    if ($outputDir !== '' && $outputDir !== '.' && !is_dir($outputDir)) {
        if (!@mkdir($outputDir, 0775, true) && !is_dir($outputDir)) {
            throw new RuntimeException("Unable to create output directory: {$outputDir}");
        }
    }

    if (is_file($outputPath) && !@unlink($outputPath)) {
        throw new RuntimeException("Unable to remove existing PHAR: {$outputPath}");
    }

    // 6. Collect files deterministically (sorted relative paths with forward slashes)
    $filesToPack = [];
    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($stagingDir, FilesystemIterator::SKIP_DOTS)
    );

    /** @var SplFileInfo $fileInfo */
    foreach ($iterator as $fileInfo) {
        if (!$fileInfo->isFile()) {
            continue;
        }
        $absPath = $fileInfo->getPathname();
        $relPath = str_replace('\\', '/', substr($absPath, strlen($stagingDir) + 1));

        // Skip VCS metadata if any package tarball contained it
        if (strpos($relPath, '.git/') !== false || substr($relPath, -4) === '.git') {
            continue;
        }

        $filesToPack[$relPath] = $absPath;
    }

    ksort($filesToPack, SORT_STRING);

    echo sprintf("Packing %d files into %s...\n", count($filesToPack), $outputPath);

    $phar = new Phar($outputPath, 0, 'sentinel-audit.phar');
    $phar->startBuffering();

    foreach ($filesToPack as $relPath => $absPath) {
        $phar->addFile($absPath, $relPath);
    }

    $stub = "#!/usr/bin/env php\n"
        . "<?php\n"
        . "Phar::mapPhar('sentinel-audit.phar');\n"
        . "require 'phar://sentinel-audit.phar/bin/sentinel-audit';\n"
        . "__HALT_COMPILER();\n";

    $phar->setStub($stub);
    $phar->stopBuffering();
    unset($phar);

    @chmod($outputPath, 0755);

    // 7. Write SHA-256 checksum file alongside the PHAR
    $sha256 = hash_file('sha256', $outputPath);
    if (!is_string($sha256) || $sha256 === '') {
        throw new RuntimeException("Failed to calculate SHA-256 hash for {$outputPath}");
    }

    $checksumPath = $outputPath . '.sha256';
    $checksumLine = sprintf("%s  %s\n", $sha256, basename($outputPath));
    if (@file_put_contents($checksumPath, $checksumLine) === false) {
        throw new RuntimeException("Failed to write checksum file: {$checksumPath}");
    }

    $sizeBytes = (int) filesize($outputPath);
    $sizeMb = $sizeBytes / 1048576;

    echo sprintf("Built:    %s (%.2f MiB)\n", $outputPath, $sizeMb);
    echo sprintf("SHA-256:  %s\n", $sha256);
    echo sprintf("Checksum: %s\n", $checksumPath);
    echo $reuseVendor
        ? "Platform: Local vendor/ (--reuse-vendor; offline test mode)\n"
        : "Platform: PHP 7.4+ (resolved via platform.php=7.4.33)\n";
} catch (Throwable $e) {
    fwrite(STDERR, 'Build failed: ' . $e->getMessage() . "\n");
    exit(1);
} finally {
    removeDirectoryRecursive($stagingDir);
}

exit(0);
