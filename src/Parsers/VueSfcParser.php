<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

final class VueSfcParser
{
    public function parse(string $content): VueSfcDocument
    {
        $template = null;
        $templateStartLine = 1;
        $script = null;
        $scriptStartLine = 1;
        $scriptLang = 'js';
        $style = null;
        $styleStartLine = 1;

        if (preg_match('/<template\b[^>]*>(.*)<\/template>/is', $content, $match, PREG_OFFSET_CAPTURE)) {
            $template = $match[1][0];
            $templateStartLine = substr_count(substr($content, 0, (int) $match[1][1]), "\n") + 1;
        }

        if (preg_match_all('/<script\b([^>]*)>(.*?)<\/script>/is', $content, $matches, PREG_OFFSET_CAPTURE)) {
            $scriptParts = [];
            foreach ($matches[2] as $idx => $scriptMatch) {
                if ($idx === 0) {
                    $scriptStartLine = substr_count(substr($content, 0, (int) $scriptMatch[1]), "\n") + 1;
                    $attrs = $matches[1][$idx][0];
                    if (preg_match('/lang\s*=\s*["\'](ts|typescript)["\']/i', $attrs) === 1) {
                        $scriptLang = 'ts';
                    }
                }
                $scriptParts[] = $scriptMatch[0];
            }
            $script = implode("\n", $scriptParts);
        }

        if (preg_match('/<style\b[^>]*>(.*?)<\/style>/is', $content, $match, PREG_OFFSET_CAPTURE)) {
            $style = $match[1][0];
            $styleStartLine = substr_count(substr($content, 0, (int) $match[1][1]), "\n") + 1;
        }

        return new VueSfcDocument(
            template: $template,
            templateStartLine: $templateStartLine,
            script: $script,
            scriptStartLine: $scriptStartLine,
            scriptLang: $scriptLang,
            style: $style,
            styleStartLine: $styleStartLine,
        );
    }
}
