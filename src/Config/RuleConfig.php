<?php

declare(strict_types=1);

namespace SentinelAudit\Config;

use SentinelAudit\Core\Severity;

final class RuleConfig
{
    public bool $enabled;
    public ?Severity $severityOverride;
    /** @var array<string, mixed> */
    public array $options;
    /** @var list<string> */
    public array $excludePaths;

    /**
     * @param array<string, mixed> $options
     * @param list<string> $excludePaths
     */
    public function __construct(
        bool $enabled = true,
        ?Severity $severityOverride = null,
        array $options = [],
        array $excludePaths = []
    ) {
        $this->enabled = $enabled;
        $this->severityOverride = $severityOverride;
        $this->options = $options;
        $this->excludePaths = $excludePaths;
    }

    /**
     * @param array<string, mixed>|bool $raw
     */
    public static function fromRaw($raw): self
    {
        if (is_bool($raw)) {
            return new self($raw);
        }

        if (!is_array($raw)) {
            return new self();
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

        return new self($enabled, $severity, $options, $excludePaths);
    }

    /**
     * @param mixed $default
     * @return mixed
     */
    public function option(string $key, $default = null)
    {
        return $this->options[$key] ?? $default;
    }
}
