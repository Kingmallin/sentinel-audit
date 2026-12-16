<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

final class FormInfo
{
    public string $method;
    public string $action;
    /** @var list<InputInfo> */
    public array $inputs;
    public bool $hasCsrfToken;
    public ?int $line;
    public string $rawSnippet;
    public bool $isImplicit;
    public bool $explicitMethod;
    /** @var array<string, string> */
    public array $attributes;

    /**
     * @param list<InputInfo> $inputs
     * @param array<string, string> $attributes
     */
    public function __construct(
        string $method,
        string $action,
        array $inputs,
        bool $hasCsrfToken,
        ?int $line,
        string $rawSnippet,
        bool $isImplicit = false,
        bool $explicitMethod = true,
        array $attributes = []
    ) {
        $this->method = $method;
        $this->action = $action;
        $this->inputs = $inputs;
        $this->hasCsrfToken = $hasCsrfToken;
        $this->line = $line;
        $this->rawSnippet = $rawSnippet;
        $this->isImplicit = $isImplicit;
        $this->explicitMethod = $explicitMethod;
        $this->attributes = $attributes;
    }

    public function normalizedMethod(): string
    {
        // Check for Laravel / Rails / Symfony method spoofing (_method input)
        foreach ($this->inputs as $input) {
            if (strtolower($input->name) === '_method' && $input->value !== '') {
                return strtoupper(trim($input->value));
            }
        }

        $method = strtoupper(trim($this->method));

        return $method !== '' ? $method : 'GET';
    }

    public function isStateChanging(): bool
    {
        return in_array($this->normalizedMethod(), ['POST', 'PUT', 'PATCH', 'DELETE'], true);
    }
}
