<?php

declare(strict_types=1);

namespace SentinelAudit\Config;

final class ConfigLoader
{
    private const DEFAULT_FILES = [
        'sentinel.json',
        '.sentinel.json',
        'sentinel.php',
        'config/sentinel.php',
    ];

    public function load(?string $explicitPath = null, ?string $baseDir = null): Config
    {
        $path = $explicitPath !== null ? $explicitPath : $this->discover($baseDir ?? getcwd() ?: '.');

        if ($path === null) {
            return new Config();
        }

        if (!is_file($path)) {
            throw new \RuntimeException(sprintf('Sentinel configuration file not found: %s', $path));
        }

        $extension = strtolower(pathinfo($path, PATHINFO_EXTENSION));

        if ($extension === 'json') {
            $raw = file_get_contents($path);
            if ($raw === false) {
                throw new \RuntimeException(sprintf('Unable to read configuration file: %s', $path));
            }
            try {
                $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
            } catch (\JsonException $e) {
                throw new \RuntimeException(sprintf('Invalid JSON in %s: %s', $path, $e->getMessage()), 0, $e);
            }
            if (!is_array($decoded)) {
                throw new \RuntimeException(sprintf('Configuration in %s must be a JSON object.', $path));
            }

            return Config::fromArray($decoded);
        }

        if ($extension === 'php') {
            $data = require $path;
            if (!is_array($data)) {
                throw new \RuntimeException(sprintf('PHP configuration file %s must return an array.', $path));
            }

            return Config::fromArray($data);
        }

        throw new \RuntimeException(sprintf('Unsupported config extension ".%s". Use .json or .php.', $extension));
    }

    public function discover(string $baseDir): ?string
    {
        $baseDir = rtrim($baseDir, '/\\');
        foreach (self::DEFAULT_FILES as $filename) {
            $candidate = $baseDir . DIRECTORY_SEPARATOR . $filename;
            if (is_file($candidate)) {
                return $candidate;
            }
        }

        return null;
    }
}
