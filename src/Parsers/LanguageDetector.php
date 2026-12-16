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
            return ['language' => 'env', 'targetType' => TargetType::ConfigFile];
        }

        // Source maps
        if (str_ends_with($lowerBase, '.js.map') || str_ends_with($lowerBase, '.css.map')) {
            return ['language' => 'sourcemap', 'targetType' => TargetType::CompiledAsset];
        }

        // Blade templates
        if (str_ends_with($lowerBase, '.blade.php')) {
            return ['language' => 'blade', 'targetType' => TargetType::SourceFile];
        }

        // Dockerfiles
        if ($lowerBase === 'dockerfile' || str_starts_with($lowerBase, 'dockerfile.') || str_ends_with($lowerBase, '.dockerfile')) {
            return ['language' => 'dockerfile', 'targetType' => TargetType::ConfigFile];
        }

        // Sensitive standalone files (pem, key, sqlite, php version pins, etc.)
        if (
            in_array($lowerBase, ['.gitignore', '.htaccess', 'php.ini', '.user.ini', '.php-version', '.tool-versions', 'id_rsa', 'id_ed25519'], true)
            || str_ends_with($lowerBase, '.pem')
            || str_ends_with($lowerBase, '.key')
            || str_ends_with($lowerBase, '.sqlite')
            || str_ends_with($lowerBase, '.sqlite3')
        ) {
            return ['language' => 'config', 'targetType' => TargetType::ConfigFile];
        }

        $isCompiledDir = false;
        foreach (self::COMPILED_DIR_SEGMENTS as $segment) {
            if (str_contains($lowerPath, $segment)) {
                $isCompiledDir = true;
                break;
            }
        }

        $ext = strtolower(pathinfo($lowerBase, PATHINFO_EXTENSION));

        return match ($ext) {
            'php', 'phtml', 'inc' => [
                'language' => 'php',
                'targetType' => str_contains($lowerPath, '/config/') ? TargetType::ConfigFile : TargetType::SourceFile,
            ],
            'vue' => ['language' => 'vue', 'targetType' => TargetType::SourceFile],
            'html', 'htm' => [
                'language' => 'html',
                'targetType' => $isCompiledDir ? TargetType::CompiledAsset : TargetType::SourceFile,
            ],
            'js', 'mjs', 'cjs', 'jsx' => [
                'language' => 'javascript',
                'targetType' => ($isCompiledDir || str_ends_with($lowerBase, '.min.js'))
                    ? TargetType::CompiledAsset
                    : TargetType::SourceFile,
            ],
            'ts', 'tsx' => ['language' => 'typescript', 'targetType' => TargetType::SourceFile],
            'sql' => ['language' => 'sql', 'targetType' => TargetType::SourceFile],
            'json' => ['language' => 'json', 'targetType' => TargetType::ConfigFile],
            'yaml', 'yml' => ['language' => 'yaml', 'targetType' => TargetType::ConfigFile],
            'ini' => ['language' => 'ini', 'targetType' => TargetType::ConfigFile],
            'conf' => ['language' => 'conf', 'targetType' => TargetType::ConfigFile],
            default => null,
        };
    }
}
