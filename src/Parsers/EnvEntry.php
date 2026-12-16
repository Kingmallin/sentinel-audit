<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

final readonly class EnvEntry
{
    public function __construct(
        public string $key,
        public string $value,
        public int $line,
        public string $rawLine,
    ) {
    }
}
