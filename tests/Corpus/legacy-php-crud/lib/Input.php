<?php

declare(strict_types=1);

final class Input
{
    private array $data;

    public function __construct()
    {
        $this->data = array_merge($_GET, $_POST);
    }

    public function get(string $key, string $default = ''): string
    {
        return (string) ($this->data[$key] ?? $default);
    }
}

function clean(string $value): string
{
    return trim($value);
}
