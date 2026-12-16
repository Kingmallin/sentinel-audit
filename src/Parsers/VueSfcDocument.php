<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

final class VueSfcDocument
{
    public ?string $template;
    public int $templateStartLine;
    public ?string $script;
    public int $scriptStartLine;
    public ?string $scriptLang;
    public ?string $style;
    public int $styleStartLine;

    public function __construct(
        ?string $template,
        int $templateStartLine,
        ?string $script,
        int $scriptStartLine,
        ?string $scriptLang,
        ?string $style,
        int $styleStartLine
    ) {
        $this->template = $template;
        $this->templateStartLine = $templateStartLine;
        $this->script = $script;
        $this->scriptStartLine = $scriptStartLine;
        $this->scriptLang = $scriptLang;
        $this->style = $style;
        $this->styleStartLine = $styleStartLine;
    }
}
