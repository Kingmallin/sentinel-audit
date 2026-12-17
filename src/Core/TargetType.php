<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

final class TargetType
{
    public const SOURCE_FILE = 'source-file';
    public const COMPILED_ASSET = 'compiled-asset';
    public const CONFIG_FILE = 'config-file';
    public const LIVE_PAGE = 'live-page';
    public const LARAVEL_RUNTIME = 'laravel-runtime';
    public const PHP_RUNTIME = 'php-runtime';
    public const COMPOSER_AUDIT = 'composer-audit';

    /** @var array<string, self> */
    private static array $instances = [];

    public string $value;

    private function __construct(string $value)
    {
        $this->value = $value;
    }

    public static function sourceFile(): self
    {
        return self::from(self::SOURCE_FILE);
    }

    public static function compiledAsset(): self
    {
        return self::from(self::COMPILED_ASSET);
    }

    public static function configFile(): self
    {
        return self::from(self::CONFIG_FILE);
    }

    public static function livePage(): self
    {
        return self::from(self::LIVE_PAGE);
    }

    public static function laravelRuntime(): self
    {
        return self::from(self::LARAVEL_RUNTIME);
    }

    public static function phpRuntime(): self
    {
        return self::from(self::PHP_RUNTIME);
    }

    public static function composerAudit(): self
    {
        return self::from(self::COMPOSER_AUDIT);
    }

    public static function from(string $value): self
    {
        if (!isset(self::$instances[$value])) {
            self::$instances[$value] = new self($value);
        }

        return self::$instances[$value];
    }
}
