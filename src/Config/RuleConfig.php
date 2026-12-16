<?php

declare(strict_types=1);

namespace SentinelAudit\Config;

use SentinelAudit\Core\Severity;

final readonly class RuleConfig
{
    /**
     * @param array<string, mixed> $options
     * @param list<string> $excludePaths
     */
    public function __construct(
        public bool $enabled = true,
        public ?Severity $severityOverride = null,
        public array $options = [],
        public array $excludePaths = [],
    ) {
    }

    /**
     * @param array<string, mixed>|bool $raw
     */
    public static function fromRaw(array|bool $raw): self
    {
        if (is_bool($raw)) {
            return new self(enabled: $raw);
        }

        $enabled = isset($raw['enabled']) ? (bool) $raw['enabled'] : true;
        $severity = isset($raw['severity']) && is_string($raw['severity'])
            ? Severity::fromString($raw['severity'])
            : null;
        $options = isset($raw['options']) && is_array($raw['options']) ? $raw['options'] : [];
        $excludePaths = isset($raw['exclude']) && is_array($raw['exclude'])
            ? array_values(array_map('strval', $raw['exclude']))
            : [];

        // Allow passing options directly at rule level for convenience (excluding reserved keys)
        foreach ($raw as $key => $value) {
            if (!in_array($key, ['enabled', 'severity', 'options', 'exclude'], true) && !array_key_exists($key, $options)) {
                $options[$key] = $value;
            }
        }

        return new self(
            enabled: $enabled,
            severityOverride: $severity,
            options: $options,
            excludePaths: $excludePaths,
        );
    }

    public function option(string $key, mixed $default = null): mixed
    {
        return $this->options[$key] ?? $default;
    }
}
