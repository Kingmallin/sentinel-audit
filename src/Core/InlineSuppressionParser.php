<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

/**
 * Supports inline suppression directives in PHP, JS, Vue, Blade, HTML, and .env files:
 *   // sentinel-ignore
 *   // sentinel-ignore: RULE_ID_1, RULE_ID_2
 *   // sentinel-ignore-next-line: RULE_ID
 *   <!-- sentinel-ignore: FORM_MISSING_CSRF -->
 *   # sentinel-ignore: SECRET_WEAK_LENGTH
 *   // sentinel-ignore-file: RULE_ID
 */
final class InlineSuppressionParser
{
    /**
     * @return array{file: list<string>, lines: array<int, list<string>>}
     */
    public function parse(string $content): array
    {
        $fileWide = [];
        $lineRules = [];

        if ($content === '' || !str_contains(strtolower($content), 'sentinel-ignore')) {
            return ['file' => [], 'lines' => []];
        }

        $lines = preg_split('/\R/', $content) ?: [];
        foreach ($lines as $idx => $lineText) {
            $lineNum = $idx + 1;

            if (preg_match('/sentinel-ignore-file(?:\s*:\s*([A-Za-z0-9_,\s-]+))?/i', $lineText, $match) === 1) {
                $fileWide = array_merge($fileWide, $this->parseRuleList($match[1] ?? ''));
                continue;
            }

            if (preg_match('/sentinel-ignore-next-line(?:\s*:\s*([A-Za-z0-9_,\s-]+))?/i', $lineText, $match) === 1) {
                $targetLine = $lineNum + 1;
                $lineRules[$targetLine] = array_merge(
                    $lineRules[$targetLine] ?? [],
                    $this->parseRuleList($match[1] ?? '')
                );
                continue;
            }

            if (preg_match('/sentinel-ignore(?:\s*:\s*([A-Za-z0-9_,\s-]+))?/i', $lineText, $match) === 1) {
                $lineRules[$lineNum] = array_merge(
                    $lineRules[$lineNum] ?? [],
                    $this->parseRuleList($match[1] ?? '')
                );
            }
        }

        return [
            'file' => array_values(array_unique($fileWide)),
            'lines' => $lineRules,
        ];
    }

    /**
     * @param array{file: list<string>, lines: array<int, list<string>>} $suppressions
     */
    public function isSuppressed(array $suppressions, string $ruleId, ?int $line): bool
    {
        $normalized = strtoupper($ruleId);

        if (in_array('*', $suppressions['file'], true) || in_array($normalized, $suppressions['file'], true)) {
            return true;
        }

        if ($line === null) {
            return false;
        }

        $forLine = $suppressions['lines'][$line] ?? [];

        return in_array('*', $forLine, true) || in_array($normalized, $forLine, true);
    }

    /**
     * @return list<string>
     */
    private function parseRuleList(string $raw): array
    {
        $trimmed = trim($raw);
        if ($trimmed === '') {
            return ['*'];
        }

        $parts = preg_split('/[,\s]+/', $trimmed) ?: [];
        $rules = [];
        foreach ($parts as $part) {
            $clean = strtoupper(trim($part, " \t\n\r\0\x0B*-/>"));
            if ($clean !== '' && preg_match('/^[A-Z0-9_]+$/', $clean) === 1) {
                $rules[] = $clean;
            }
        }

        return $rules !== [] ? $rules : ['*'];
    }
}
