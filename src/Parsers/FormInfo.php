<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

final readonly class FormInfo
{
    /**
     * @param list<InputInfo> $inputs
     * @param array<string, string> $attributes
     */
    public function __construct(
        public string $method,
        public string $action,
        public array $inputs,
        public bool $hasCsrfToken,
        public ?int $line,
        public string $rawSnippet,
        public bool $isImplicit = false,
        public bool $explicitMethod = true,
        public array $attributes = [],
    ) {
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
