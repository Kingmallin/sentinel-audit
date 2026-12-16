<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

final class EnvEntry
{
    public string $key;
    public string $value;
    public int $line;
    public string $rawLine;

    public function __construct(
        string $key,
        string $value,
        int $line,
        string $rawLine
    ) {
        $this->key = $key;
        $this->value = $value;
        $this->line = $line;
        $this->rawLine = $rawLine;
    }
}
