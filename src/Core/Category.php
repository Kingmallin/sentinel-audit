<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

enum Category: string
{
    case FormsDb = 'forms-db';
    case AuthAccess = 'auth-access';
    case SecretsConfig = 'secrets-config';
    case PhpLaravel = 'php-laravel';
    case VueFrontend = 'vue-frontend';
    case LiveHttp = 'live-http';
    case Custom = 'custom';

    public function label(): string
    {
        return match ($this) {
            self::FormsDb => 'Forms & DB Exposure',
            self::AuthAccess => 'Auth & Access Control',
            self::SecretsConfig => 'Secrets & Config Hygiene',
            self::PhpLaravel => 'PHP & Laravel Code Security',
            self::VueFrontend => 'Vue, JS & Compiled Assets',
            self::LiveHttp => 'Live HTTP / DAST',
            self::Custom => 'Custom Policy Rules',
        };
    }

    public static function fromString(string $value): self
    {
        return self::tryFrom(strtolower(trim($value)))
            ?? throw new \InvalidArgumentException(sprintf(
                'Invalid category "%s". Allowed values: %s.',
                $value,
                implode(', ', array_map(static fn (self $c): string => $c->value, self::cases()))
            ));
    }
}
