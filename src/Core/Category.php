<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

final class Category
{
    public const FORMS_DB = 'forms-db';
    public const AUTH_ACCESS = 'auth-access';
    public const SECRETS_CONFIG = 'secrets-config';
    public const PHP_LARAVEL = 'php-laravel';
    public const VUE_FRONTEND = 'vue-frontend';
    public const LIVE_HTTP = 'live-http';
    public const CUSTOM = 'custom';

    /** @var array<string, self> */
    private static array $instances = [];

    public string $value;

    private function __construct(string $value)
    {
        $this->value = $value;
    }

    public static function formsDb(): self
    {
        return self::from(self::FORMS_DB);
    }

    public static function authAccess(): self
    {
        return self::from(self::AUTH_ACCESS);
    }

    public static function secretsConfig(): self
    {
        return self::from(self::SECRETS_CONFIG);
    }

    public static function phpLaravel(): self
    {
        return self::from(self::PHP_LARAVEL);
    }

    public static function vueFrontend(): self
    {
        return self::from(self::VUE_FRONTEND);
    }

    public static function liveHttp(): self
    {
        return self::from(self::LIVE_HTTP);
    }

    public static function custom(): self
    {
        return self::from(self::CUSTOM);
    }

    /**
     * @return list<self>
     */
    public static function cases(): array
    {
        return [
            self::formsDb(),
            self::authAccess(),
            self::secretsConfig(),
            self::phpLaravel(),
            self::vueFrontend(),
            self::liveHttp(),
            self::custom(),
        ];
    }

    public static function tryFrom(string $value): ?self
    {
        if (!in_array($value, [
            self::FORMS_DB,
            self::AUTH_ACCESS,
            self::SECRETS_CONFIG,
            self::PHP_LARAVEL,
            self::VUE_FRONTEND,
            self::LIVE_HTTP,
            self::CUSTOM,
        ], true)) {
            return null;
        }

        if (!isset(self::$instances[$value])) {
            self::$instances[$value] = new self($value);
        }

        return self::$instances[$value];
    }

    public static function from(string $value): self
    {
        $instance = self::tryFrom($value);
        if ($instance === null) {
            throw new \InvalidArgumentException(sprintf('Invalid category "%s".', $value));
        }

        return $instance;
    }

    public function label(): string
    {
        switch ($this->value) {
            case self::FORMS_DB:
                return 'Forms & DB Exposure';
            case self::AUTH_ACCESS:
                return 'Auth & Access Control';
            case self::SECRETS_CONFIG:
                return 'Secrets & Config Hygiene';
            case self::PHP_LARAVEL:
                return 'PHP & Laravel Code Security';
            case self::VUE_FRONTEND:
                return 'Vue, JS & Compiled Assets';
            case self::LIVE_HTTP:
                return 'Live HTTP / DAST';
            default:
                return 'Custom Policy Rules';
        }
    }

    public static function fromString(string $value): self
    {
        $resolved = self::tryFrom(strtolower(trim($value)));
        if ($resolved === null) {
            throw new \InvalidArgumentException(sprintf(
                'Invalid category "%s". Allowed values: %s.',
                $value,
                implode(', ', array_map(static fn (self $c): string => $c->value, self::cases()))
            ));
        }

        return $resolved;
    }
}
