<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

final class InputInfo
{
    public string $tag;
    public string $name;
    public string $type;
    public string $value;
    public ?int $line;
    public string $rawSnippet;
    /** @var array<string, string> */
    public array $attributes;

    /**
     * @param array<string, string> $attributes
     */
    public function __construct(
        string $tag,
        string $name,
        string $type,
        string $value,
        ?int $line,
        string $rawSnippet,
        array $attributes = []
    ) {
        $this->tag = $tag;
        $this->name = $name;
        $this->type = $type;
        $this->value = $value;
        $this->line = $line;
        $this->rawSnippet = $rawSnippet;
        $this->attributes = $attributes;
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
