<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

final class Severity
{
    public const INFO = 'info';
    public const LOW = 'low';
    public const MEDIUM = 'medium';
    public const HIGH = 'high';
    public const CRITICAL = 'critical';

    /** @var array<string, self> */
    private static array $instances = [];

    public string $value;

    private function __construct(string $value)
    {
        $this->value = $value;
    }

    public static function info(): self
    {
        return self::from(self::INFO);
    }

    public static function low(): self
    {
        return self::from(self::LOW);
    }

    public static function medium(): self
    {
        return self::from(self::MEDIUM);
    }

    public static function high(): self
    {
        return self::from(self::HIGH);
    }

    public static function critical(): self
    {
        return self::from(self::CRITICAL);
    }

    /**
     * @return list<self>
     */
    public static function cases(): array
    {
        return [
            self::info(),
            self::low(),
            self::medium(),
            self::high(),
            self::critical(),
        ];
    }

    public static function tryFrom(string $value): ?self
    {
        if (!in_array($value, [self::INFO, self::LOW, self::MEDIUM, self::HIGH, self::CRITICAL], true)) {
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
            throw new \InvalidArgumentException(sprintf('Invalid severity "%s".', $value));
        }

        return $instance;
    }

    public function weight(): int
    {
        switch ($this->value) {
            case self::INFO:
                return 1;
            case self::LOW:
                return 2;
            case self::MEDIUM:
                return 3;
            case self::HIGH:
                return 4;
            case self::CRITICAL:
                return 5;
        }

        return 1;
    }

    public function meetsMinimum(self $minimum): bool
    {
        return $this->weight() >= $minimum->weight();
    }

    public function sarifLevel(): string
    {
        switch ($this->value) {
            case self::CRITICAL:
            case self::HIGH:
                return 'error';
            case self::MEDIUM:
                return 'warning';
            default:
                return 'note';
        }
    }

    public function securitySeverityScore(): string
    {
        switch ($this->value) {
            case self::CRITICAL:
                return '9.5';
            case self::HIGH:
                return '7.8';
            case self::MEDIUM:
                return '5.5';
            case self::LOW:
                return '3.0';
            default:
                return '1.0';
        }
    }

    public static function fromString(string $value): self
    {
        $resolved = self::tryFrom(strtolower(trim($value)));
        if ($resolved === null) {
            throw new \InvalidArgumentException(sprintf(
                'Invalid severity "%s". Allowed values: %s.',
                $value,
                implode(', ', array_map(static fn (self $s): string => $s->value, self::cases()))
            ));
        }

        return $resolved;
    }
}
