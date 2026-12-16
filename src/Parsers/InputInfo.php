<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

final readonly class InputInfo
{
    /**
     * @param array<string, string> $attributes
     */
    public function __construct(
        public string $tag,
        public string $name,
        public string $type,
        public string $value,
        public ?int $line,
        public string $rawSnippet,
        public array $attributes = [],
    ) {
    }

    public function isHidden(): bool
    {
        return strtolower($this->type) === 'hidden';
    }

    public function isPassword(): bool
    {
        return strtolower($this->type) === 'password'
            || str_contains(strtolower($this->name), 'password')
            || str_contains(strtolower($this->name), 'passwd');
    }
}
