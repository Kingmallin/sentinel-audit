<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

final readonly class VueSfcDocument
{
    public function __construct(
        public ?string $template,
        public int $templateStartLine,
        public ?string $script,
        public int $scriptStartLine,
        public ?string $scriptLang,
        public ?string $style,
        public int $styleStartLine,
    ) {
    }
}
