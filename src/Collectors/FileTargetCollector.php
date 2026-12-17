<?php

declare(strict_types=1);

namespace SentinelAudit\Collectors;

use SentinelAudit\Config\Config;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\TargetType;
use SentinelAudit\Parsers\LanguageDetector;
use Symfony\Component\Finder\Finder;

final class FileTargetCollector
{
    private LanguageDetector $detector;

    public function __construct(?LanguageDetector $detector = null)
    {
        $this->detector = $detector ?? new LanguageDetector();
    }

    /**
     * @param list<string> $paths
     * @return array{targets: list<ScanTarget>, errors: list<string>, rootDir: string}
     */
    public function collect(array $paths, Config $config): array
    {
        $targets = [];
        $errors = [];
        $seen = [];

        $firstPath = $paths[0] ?? (getcwd() ?: '.');
        $rootDir = is_dir($firstPath)
            ? (realpath($firstPath) ?: $firstPath)
            : (realpath(dirname($firstPath)) ?: dirname($firstPath));

        foreach ($paths as $inputPath) {
            if (!file_exists($inputPath)) {
                $errors[] = sprintf('Target path does not exist: %s', $inputPath);
                continue;
            }

            if (is_file($inputPath)) {
                $real = realpath($inputPath);
                if ($real === false) {
                    continue;
                }
                if (is_link($inputPath)) {
                    $linkParent = realpath(dirname($inputPath));
                    if ($linkParent !== false && !$this->isWithinDirectory($real, $linkParent)) {
                        continue;
                    }
                }
                if (isset($seen[$real])) {
                    continue;
                }
                $seen[$real] = true;

                $relative = $this->relativePath($real, $rootDir);
                $target = $this->buildFileTarget($real, $relative, $config);
                if ($target !== null) {
                    $targets[] = $target;
                }
                continue;
            }

            $baseReal = realpath($inputPath);
            if ($baseReal === false) {
                $errors[] = sprintf('Target directory could not be resolved: %s', $inputPath);
                continue;
            }
            $finder = (new Finder())
                ->files()
                ->in($baseReal)
                ->ignoreDotFiles(false)
                ->ignoreVCS(true)
                ->ignoreUnreadableDirs()
                ->exclude(['vendor', 'node_modules', '.git', '.phpunit.cache']);

            foreach ($finder as $file) {
                $real = $file->getRealPath();
                if ($real === false || isset($seen[$real])) {
                    continue;
                }
                // Reject symlinks whose target resolves outside the scanned root directory
                if (!$this->isWithinDirectory($real, $baseReal)) {
                    continue;
                }
                $seen[$real] = true;

                $relative = $this->relativePath($real, $rootDir);
                if ($config->isPathExcluded($relative)) {
                    continue;
                }

                $target = $this->buildFileTarget($real, $relative, $config);
                if ($target !== null) {
                    $targets[] = $target;
                }
            }
        }

        return [
            'targets' => $targets,
            'errors' => $errors,
            'rootDir' => $rootDir,
        ];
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

        // For binary sensitive artifacts (.sqlite, .pem, .key, .map) we still emit a target even without reading huge binary blobs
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
                ['size' => $size ?: 0],
            );
        }

        $effectiveMaxBytes = in_array($lowerBase, ['composer.lock', 'package-lock.json'], true)
            ? max($config->maxFileSizeBytes, 10485760)
            : $config->maxFileSizeBytes;

        if ($size === false || $size > $effectiveMaxBytes) {
            return null;
        }

        $content = @file_get_contents($absolutePath);
        if ($content === false) {
            return null;
        }

        // Skip binary files containing null bytes
        if (str_contains($content, "\0")) {
            return null;
        }

        $language = $detected['language'];
        // Legacy Apache/PHP setups frequently embed <?php or <?= tags inside .html / .htm / .index / .shtml pages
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

    private function isWithinDirectory(string $realPath, string $realRoot): bool
    {
        $normRoot = rtrim($realRoot, DIRECTORY_SEPARATOR . '/\\');
        $normPath = $realPath;

        if (DIRECTORY_SEPARATOR === '\\') {
            $normRoot = strtolower(str_replace('/', '\\', $normRoot));
            $normPath = strtolower(str_replace('/', '\\', $normPath));
        }

        if ($normRoot === '') {
            return str_starts_with($normPath, DIRECTORY_SEPARATOR);
        }

        return $normPath === $normRoot || str_starts_with($normPath, $normRoot . DIRECTORY_SEPARATOR);
    }

    private function relativePath(string $absolutePath, string $rootDir): string
    {
        $normAbs = str_replace('\\', '/', $absolutePath);
        $normRoot = rtrim(str_replace('\\', '/', $rootDir), '/');

        if ($normAbs === $normRoot) {
            return basename($normAbs);
        }

        if (str_starts_with($normAbs, $normRoot . '/')) {
            return substr($normAbs, strlen($normRoot) + 1);
        }

        return $normAbs;
    }
}
