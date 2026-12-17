<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

use SentinelAudit\Core\TargetType;

final class LanguageDetector
{
    private const COMPILED_DIR_SEGMENTS = [
        '/dist/',
        '/build/',
        '/public/build/',
        '/public/assets/',
        '/out/',
        '/.output/',
    ];

    /**
     * @return array{language: string, targetType: TargetType}|null
     */
    public function detect(string $relativePath): ?array
    {
        $normalized = '/' . ltrim(str_replace('\\', '/', $relativePath), '/');
        $basename = basename($normalized);
        $lowerBase = strtolower($basename);
        $lowerPath = strtolower($normalized);

        // .env files
        if ($lowerBase === '.env' || str_starts_with($lowerBase, '.env.')) {
            return ['language' => 'env', 'targetType' => TargetType::configFile()];
        }

        // Source maps
        if (str_ends_with($lowerBase, '.js.map') || str_ends_with($lowerBase, '.css.map')) {
            return ['language' => 'sourcemap', 'targetType' => TargetType::compiledAsset()];
        }

        // Blade templates
        if (str_ends_with($lowerBase, '.blade.php')) {
            return ['language' => 'blade', 'targetType' => TargetType::sourceFile()];
        }

        // Composer lockfile (JSON format with .lock extension)
        if ($lowerBase === 'composer.lock') {
            return ['language' => 'composer-lock', 'targetType' => TargetType::configFile()];
        }

        // Dockerfiles
        if ($lowerBase === 'dockerfile' || str_starts_with($lowerBase, 'dockerfile.') || str_ends_with($lowerBase, '.dockerfile')) {
            return ['language' => 'dockerfile', 'targetType' => TargetType::configFile()];
        }

        // Sensitive standalone files (pem, key, sqlite, php version pins, etc.)
        if (
            in_array($lowerBase, ['.gitignore', '.htaccess', 'php.ini', '.user.ini', '.php-version', '.tool-versions', 'id_rsa', 'id_ed25519'], true)
            || str_ends_with($lowerBase, '.pem')
            || str_ends_with($lowerBase, '.key')
            || str_ends_with($lowerBase, '.sqlite')
            || str_ends_with($lowerBase, '.sqlite3')
        ) {
            return ['language' => 'config', 'targetType' => TargetType::configFile()];
        }

        $isCompiledDir = false;
        foreach (self::COMPILED_DIR_SEGMENTS as $segment) {
            if (str_contains($lowerPath, $segment)) {
                $isCompiledDir = true;
                break;
            }
        }

        $ext = strtolower(pathinfo($lowerBase, PATHINFO_EXTENSION));

        switch ($ext) {
            case 'php':
            case 'phtml':
            case 'inc':
            case 'php5':
            case 'php7':
            case 'php4':
            case 'php3':
            case 'phps':
                return [
                    'language' => 'php',
                    'targetType' => str_contains($lowerPath, '/config/') ? TargetType::configFile() : TargetType::sourceFile(),
                ];
            case 'vue':
                return ['language' => 'vue', 'targetType' => TargetType::sourceFile()];
            case 'html':
            case 'htm':
            case 'index':
            case 'shtml':
            case 'xhtml':
            case 'tpl':
                return [
                    'language' => 'html',
                    'targetType' => $isCompiledDir ? TargetType::compiledAsset() : TargetType::sourceFile(),
                ];
            case 'js':
            case 'mjs':
            case 'cjs':
            case 'jsx':
                return [
                    'language' => 'javascript',
                    'targetType' => ($isCompiledDir
                        || str_ends_with($lowerBase, '.min.js')
                        || str_ends_with($lowerBase, '.min.mjs')
                        || str_ends_with($lowerBase, '.min.cjs'))
                        ? TargetType::compiledAsset()
                        : TargetType::sourceFile(),
                ];
            case 'ts':
            case 'tsx':
                return [
                    'language' => 'typescript',
                    'targetType' => $isCompiledDir ? TargetType::compiledAsset() : TargetType::sourceFile(),
                ];
            case 'sql':
                return ['language' => 'sql', 'targetType' => TargetType::sourceFile()];
            case 'json':
                return ['language' => 'json', 'targetType' => TargetType::configFile()];
            case 'yaml':
            case 'yml':
                return ['language' => 'yaml', 'targetType' => TargetType::configFile()];
            case 'ini':
                return ['language' => 'ini', 'targetType' => TargetType::configFile()];
            case 'conf':
                return ['language' => 'conf', 'targetType' => TargetType::configFile()];
            default:
                return null;
        }
    }
}
