<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

enum Severity: string
{
    case Info = 'info';
    case Low = 'low';
    case Medium = 'medium';
    case High = 'high';
    case Critical = 'critical';

    public function weight(): int
    {
        return match ($this) {
            self::Info => 1,
            self::Low => 2,
            self::Medium => 3,
            self::High => 4,
            self::Critical => 5,
        };
    }

    public function meetsMinimum(self $minimum): bool
    {
        return $this->weight() >= $minimum->weight();
    }

    public function sarifLevel(): string
    {
        return match ($this) {
            self::Critical, self::High => 'error',
            self::Medium => 'warning',
            self::Low, self::Info => 'note',
        };
    }

    public function securitySeverityScore(): string
    {
        return match ($this) {
            self::Critical => '9.5',
            self::High => '7.8',
            self::Medium => '5.5',
            self::Low => '3.0',
            self::Info => '1.0',
        };
    }

    public static function fromString(string $value): self
    {
        return self::tryFrom(strtolower(trim($value)))
            ?? throw new \InvalidArgumentException(sprintf(
                'Invalid severity "%s". Allowed values: %s.',
                $value,
                implode(', ', array_map(static fn (self $s): string => $s->value, self::cases()))
            ));
    }
}
