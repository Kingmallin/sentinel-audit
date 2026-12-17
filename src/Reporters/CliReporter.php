<?php

declare(strict_types=1);

namespace SentinelAudit\Reporters;

use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScanResult;
use SentinelAudit\Core\Severity;

final class CliReporter implements ReporterInterface
{
    private const VALID_GROUPS = ['none', 'rule', 'file', 'severity'];

    private bool $useColor;
    private bool $summaryOnly;
    private string $groupBy;

    public function __construct(bool $useColor = true, bool $summaryOnly = false, string $groupBy = 'none')
    {
        $normalizedGroup = strtolower(trim($groupBy));
        if (!in_array($normalizedGroup, self::VALID_GROUPS, true)) {
            throw new \InvalidArgumentException(sprintf(
                'Invalid group-by value "%s". Allowed values: %s.',
                $groupBy,
                implode(', ', self::VALID_GROUPS)
            ));
        }

        $this->useColor = $useColor;
        $this->summaryOnly = $summaryOnly;
        $this->groupBy = $normalizedGroup;
    }

    public function render(ScanResult $result): string
    {
        $out = [];
        $out[] = '';
        $out[] = $this->style('Sentinel Audit — Security Scan Report', '1;36');
        $out[] = str_repeat('─', 72);

        $eolBanner = $this->legacyPhpBanner($result);
        if ($eolBanner !== null) {
            $out[] = $this->style($this->sanitizeTerminalText($eolBanner), '1;37;41');
            $out[] = str_repeat('─', 72);
        }

        if ($result->findings === []) {
            $out[] = $this->style('PASS: No vulnerabilities matched your active rules and severity threshold.', '1;32');
        } elseif ($this->summaryOnly) {
            $this->renderSummaryBody($result, $out);
        } else {
            switch ($this->groupBy) {
                case 'rule':
                    $this->renderGroupedByRule($result, $out);
                    break;
                case 'file':
                    $this->renderGroupedByFile($result, $out);
                    break;
                case 'severity':
                    $this->renderGroupedBySeverity($result, $out);
                    break;
                default:
                    $this->renderFlat($result, $out);
                    break;
            }
        }

        if ($result->errors !== []) {
            $out[] = $this->style('Warnings / Collector Errors:', '1;33');
            foreach ($result->errors as $err) {
                $out[] = '  - ' . $this->sanitizeTerminalText($err);
            }
            $out[] = '';
        }

        $counts = $result->countsBySeverity();
        $out[] = str_repeat('─', 72);
        $out[] = sprintf(
            'Summary: %d finding(s) | Critical: %d | High: %d | Medium: %d | Low: %d | Info: %d',
            count($result->findings),
            $counts['critical'],
            $counts['high'],
            $counts['medium'],
            $counts['low'],
            $counts['info']
        );
        $out[] = sprintf(
            'Scanned %d target(s) with %d active rule(s) in %.3fs (%s)',
            $result->targetsScanned,
            $result->rulesExecuted,
            $result->durationSeconds,
            $this->formatSuppressedFooter($result)
        );
        $out[] = '';

        return implode("\n", $out);
    }

    /**
     * @param list<string> $out
     */
    private function renderFlat(ScanResult $result, array &$out): void
    {
        foreach ($result->findings as $idx => $finding) {
            $badge = $this->severityBadge($finding->severity);
            $location = $this->sanitizeTerminalText($this->formatLocation($finding));
            $tagStr = $this->formatTags($finding);

            $out[] = sprintf(
                '%d. %s %s %s',
                $idx + 1,
                $badge,
                $this->style($this->sanitizeTerminalText($finding->ruleId), '1'),
                $this->style($this->sanitizeTerminalText($finding->title . $tagStr), '0;37')
            );
            $out[] = sprintf('   Target:  %s (%s)', $this->style($location, '0;36'), $finding->category->value);
            $out[] = sprintf('   Detail:  %s', $this->sanitizeTerminalText($finding->description));

            $flow = $this->formatTaintFlow($finding);
            if ($flow !== null) {
                $out[] = sprintf('   Flow:    %s', $this->style($this->sanitizeTerminalText($flow), '0;35'));
            }

            if ($finding->snippet !== null && $finding->snippet !== '') {
                $out[] = sprintf('   Code:    %s', $this->style($this->sanitizeTerminalText($finding->snippet), '0;33'));
            }
            if ($finding->remediation !== '') {
                $out[] = sprintf('   Fix:     %s', $this->sanitizeTerminalText($finding->remediation));
            }
            $out[] = '';
        }
    }

    /**
     * @param list<string> $out
     */
    private function renderGroupedByRule(ScanResult $result, array &$out): void
    {
        $groups = $result->groupByRule();
        $groupIdx = 0;

        foreach ($groups as $ruleId => $items) {
            $groupIdx++;
            $lead = $this->highestSeverityFinding($items);
            $tagStr = $this->formatTags($lead);
            $countLabel = sprintf('(%d occurrence%s)', count($items), count($items) === 1 ? '' : 's');

            $out[] = sprintf(
                '%d. %s %s %s %s',
                $groupIdx,
                $this->severityBadge($lead->severity),
                $this->style($this->sanitizeTerminalText($ruleId), '1'),
                $this->style($this->sanitizeTerminalText($lead->title . $tagStr), '0;37'),
                $this->style($countLabel, '1;36')
            );

            $sharedFix = '';
            foreach ($items as $item) {
                if ($item->remediation !== '') {
                    $sharedFix = $item->remediation;
                    break;
                }
            }
            if ($sharedFix !== '') {
                $out[] = sprintf('   Fix:     %s', $this->sanitizeTerminalText($sharedFix));
            }

            foreach ($items as $item) {
                $location = $this->sanitizeTerminalText($this->formatLocation($item));
                $sevSuffix = $item->severity->value !== $lead->severity->value
                    ? ' ' . $this->severityBadge($item->severity)
                    : '';
                $out[] = sprintf(
                    '   - %s (%s)%s',
                    $this->style($location, '0;36'),
                    $item->category->value,
                    $sevSuffix
                );
                $out[] = sprintf('     Detail: %s', $this->sanitizeTerminalText($item->description));

                $flow = $this->formatTaintFlow($item);
                if ($flow !== null) {
                    $out[] = sprintf('     Flow:   %s', $this->style($this->sanitizeTerminalText($flow), '0;35'));
                }

                if ($item->snippet !== null && $item->snippet !== '') {
                    $out[] = sprintf('     Code:   %s', $this->style($this->sanitizeTerminalText($item->snippet), '0;33'));
                }
            }

            $out[] = '';
        }
    }

    /**
     * @param list<string> $out
     */
    private function renderGroupedByFile(ScanResult $result, array &$out): void
    {
        $groups = $result->groupByFile();

        foreach ($groups as $filePath => $items) {
            $sevSummary = $this->compactSeveritySummary($items);
            $out[] = sprintf(
                '%s (%d finding%s: %s)',
                $this->style($this->sanitizeTerminalText($filePath), '1;36'),
                count($items),
                count($items) === 1 ? '' : 's',
                $sevSummary
            );

            foreach ($items as $item) {
                $lineLabel = $item->line !== null ? sprintf('L%d', $item->line) : '—';
                $tagStr = $this->formatTags($item);

                $out[] = sprintf(
                    '  %s %s %s %s',
                    $this->style($this->padRight($lineLabel, 6), '0;36'),
                    $this->severityBadge($item->severity),
                    $this->style($this->sanitizeTerminalText($item->ruleId), '1'),
                    $this->style($this->sanitizeTerminalText($item->title . $tagStr), '0;37')
                );
                $out[] = sprintf('     Detail: %s', $this->sanitizeTerminalText($item->description));

                $flow = $this->formatTaintFlow($item);
                if ($flow !== null) {
                    $out[] = sprintf('     Flow:   %s', $this->style($this->sanitizeTerminalText($flow), '0;35'));
                }

                if ($item->snippet !== null && $item->snippet !== '') {
                    $out[] = sprintf('     Code:   %s', $this->style($this->sanitizeTerminalText($item->snippet), '0;33'));
                }
                if ($item->remediation !== '') {
                    $out[] = sprintf('     Fix:    %s', $this->sanitizeTerminalText($item->remediation));
                }
            }

            $out[] = '';
        }
    }

    /**
     * @param list<string> $out
     */
    private function renderGroupedBySeverity(ScanResult $result, array &$out): void
    {
        $bands = $result->groupBySeverity();

        foreach ($bands as $sevValue => $items) {
            $sev = Severity::from($sevValue);
            $banner = sprintf('=== %s (%d) ===', strtoupper($sevValue), count($items));
            $out[] = $this->severityHeader($sev, $banner);

            foreach ($items as $idx => $finding) {
                $location = $this->sanitizeTerminalText($this->formatLocation($finding));
                $tagStr = $this->formatTags($finding);

                $out[] = sprintf(
                    '  %d. %s %s',
                    $idx + 1,
                    $this->style($this->sanitizeTerminalText($finding->ruleId), '1'),
                    $this->style($this->sanitizeTerminalText($finding->title . $tagStr), '0;37')
                );
                $out[] = sprintf('     Target: %s (%s)', $this->style($location, '0;36'), $finding->category->value);
                $out[] = sprintf('     Detail: %s', $this->sanitizeTerminalText($finding->description));

                $flow = $this->formatTaintFlow($finding);
                if ($flow !== null) {
                    $out[] = sprintf('     Flow:   %s', $this->style($this->sanitizeTerminalText($flow), '0;35'));
                }

                if ($finding->snippet !== null && $finding->snippet !== '') {
                    $out[] = sprintf('     Code:   %s', $this->style($this->sanitizeTerminalText($finding->snippet), '0;33'));
                }
                if ($finding->remediation !== '') {
                    $out[] = sprintf('     Fix:    %s', $this->sanitizeTerminalText($finding->remediation));
                }
            }

            $out[] = '';
        }
    }

    /**
     * @param list<string> $out
     */
    private function renderSummaryBody(ScanResult $result, array &$out): void
    {
        $byCategory = $result->countsByCategory();
        if ($byCategory !== []) {
            $packParts = [];
            foreach ($byCategory as $cat => $count) {
                $packParts[] = sprintf('%s: %d', $cat, $count);
            }
            $out[] = 'By pack: ' . implode(' | ', $packParts);
            $out[] = '';
        }

        if ($this->groupBy === 'file') {
            $rows = [];
            foreach ($result->groupByFile() as $file => $items) {
                $lead = $this->highestSeverityFinding($items);
                $ruleIds = [];
                foreach ($items as $f) {
                    $ruleIds[$f->ruleId] = true;
                }
                $ruleList = $this->strTruncate(implode(', ', array_keys($ruleIds)), 48);
                $rows[] = [
                    $file,
                    (string) count($items),
                    strtoupper($lead->severity->value),
                    $ruleList,
                ];
            }

            $this->renderAsciiTable(['File', 'Count', 'Max Sev', 'Rules'], $rows, $out);
        } elseif ($this->groupBy === 'severity') {
            $rows = [];
            foreach ($result->groupBySeverity() as $sevValue => $items) {
                $ruleIds = [];
                $files = [];
                foreach ($items as $f) {
                    $ruleIds[$f->ruleId] = true;
                    $files[$f->target] = true;
                }
                $ruleList = $this->strTruncate(implode(', ', array_keys($ruleIds)), 48);
                $rows[] = [
                    strtoupper($sevValue),
                    (string) count($items),
                    (string) count($files),
                    $ruleList,
                ];
            }

            $this->renderAsciiTable(['Severity', 'Count', 'Files', 'Rules'], $rows, $out);
        } else {
            $rows = [];
            foreach ($result->groupByRule() as $ruleId => $items) {
                $lead = $this->highestSeverityFinding($items);
                $title = $this->strTruncate($lead->title, 48);
                $rows[] = [
                    $ruleId,
                    strtoupper($lead->severity->value),
                    $lead->category->value,
                    (string) count($items),
                    $title,
                ];
            }

            $this->renderAsciiTable(['Rule ID', 'Severity', 'Pack', 'Count', 'Title'], $rows, $out);
        }

        $out[] = '';
    }

    /**
     * @param list<string> $headers
     * @param list<list<string>> $rows
     * @param list<string> $out
     */
    private function renderAsciiTable(array $headers, array $rows, array &$out): void
    {
        $sanitizedHeaders = array_map([$this, 'sanitizeTerminalText'], $headers);
        $sanitizedRows = [];
        foreach ($rows as $row) {
            $sanitizedRows[] = array_map([$this, 'sanitizeTerminalText'], $row);
        }

        $widths = [];
        foreach ($sanitizedHeaders as $col => $header) {
            $widths[$col] = $this->strWidth($header);
        }
        foreach ($sanitizedRows as $row) {
            foreach ($row as $col => $cell) {
                $len = $this->strWidth($cell);
                if (!isset($widths[$col]) || $len > $widths[$col]) {
                    $widths[$col] = $len;
                }
            }
        }

        $sepParts = [];
        foreach ($widths as $w) {
            $sepParts[] = str_repeat('-', $w + 2);
        }
        $border = '+' . implode('+', $sepParts) . '+';

        $out[] = $border;
        $headerCells = [];
        foreach ($sanitizedHeaders as $col => $header) {
            $headerCells[] = ' ' . $this->padRight($header, $widths[$col]) . ' ';
        }
        $out[] = '|' . implode('|', $headerCells) . '|';
        $out[] = $border;

        foreach ($sanitizedRows as $row) {
            $cells = [];
            foreach ($row as $col => $cell) {
                $cells[] = ' ' . $this->padRight($cell, $widths[$col]) . ' ';
            }
            $out[] = '|' . implode('|', $cells) . '|';
        }
        $out[] = $border;
    }

    private function sanitizeTerminalText(string $text): string
    {
        // Strip ANSI 7-bit CSI (\x1b[...m), OSC (\x1b]...\x07 or \x1b\\), and other ESC sequences
        $clean = preg_replace('/\x1b(?:\[[0-9;?]*[ -\/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\\\)|[@-Z\\\\\-_])/', '', $text) ?? $text;

        // Strip UTF-8 encoded C1 CSI (U+009B), C1 OSC (U+009D), and all C1 control chars (U+0080..U+009F)
        $clean = preg_replace('/\xC2\x9B[0-9;?]*[ -\/]*[@-~]/', '', $clean) ?? $clean;
        $clean = preg_replace('/\xC2\x9D[^\x07\x1b\xC2]*(?:\x07|\x1b\\\\|\xC2\x9C)/', '', $clean) ?? $clean;
        $clean = preg_replace('/\xC2[\x80-\x9F]/', '', $clean) ?? $clean;

        // Strip raw invalid single-byte C1 sequences (\x9B... CSI, \x80-\x9F) WITHOUT corrupting
        // valid multi-byte UTF-8 sequences (whose continuation bytes also fall in \x80-\xBF).
        $clean = preg_replace(
            '/(?:[\xC2-\xDF][\x80-\xBF]|\xE0[\xA0-\xBF][\x80-\xBF]|[\xE1-\xEC\xEE\xEF][\x80-\xBF]{2}|\xED[\x80-\x9F][\x80-\xBF]|\xF0[\x90-\xBF][\x80-\xBF]{2}|[\xF1-\xF3][\x80-\xBF]{3}|\xF4[\x80-\x8F][\x80-\xBF]{2})(*SKIP)(*F)|\x9B[0-9;?]*[ -\/]*[@-~]|[\x80-\x9F]/',
            '',
            $clean
        ) ?? $clean;

        // Scrub any remaining invalid UTF-8 bytes so mb_strlen / terminal output stays well-formed
        if (preg_match('//u', $clean) !== 1) {
            if (function_exists('mb_scrub')) {
                $clean = mb_scrub($clean, 'UTF-8');
            } elseif (function_exists('iconv')) {
                $scrubbed = @iconv('UTF-8', 'UTF-8//IGNORE', $clean);
                if (is_string($scrubbed)) {
                    $clean = $scrubbed;
                }
            }
        }

        // Strip C0 control chars (NUL, BEL, CR, LF, etc.) and DEL
        $clean = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $clean) ?? $clean;

        return $clean;
    }

    private function strWidth(string $text): int
    {
        if (function_exists('mb_strlen')) {
            return mb_strlen($text, 'UTF-8');
        }

        $count = @preg_match_all('/./u', $text);

        return is_int($count) ? $count : strlen($text);
    }

    private function strTruncate(string $text, int $maxWidth): string
    {
        $sanitized = $this->sanitizeTerminalText($text);
        if ($this->strWidth($sanitized) <= $maxWidth) {
            return $sanitized;
        }

        $cut = max(0, $maxWidth - 3);
        if (function_exists('mb_substr')) {
            return mb_substr($sanitized, 0, $cut, 'UTF-8') . '...';
        }
        if (preg_match('/^(.{0,' . $cut . '})/u', $sanitized, $m) === 1) {
            return $m[1] . '...';
        }

        return substr($sanitized, 0, $cut) . '...';
    }

    private function padRight(string $text, int $width): string
    {
        $pad = $width - $this->strWidth($text);

        return $pad > 0 ? ($text . str_repeat(' ', $pad)) : $text;
    }

    /**
     * @param list<Finding> $items
     */
    private function highestSeverityFinding(array $items): Finding
    {
        $best = $items[0];
        foreach ($items as $item) {
            if ($item->severity->weight() > $best->severity->weight()) {
                $best = $item;
            }
        }

        return $best;
    }

    /**
     * @param list<Finding> $items
     */
    private function compactSeveritySummary(array $items): string
    {
        $counts = [
            Severity::CRITICAL => 0,
            Severity::HIGH => 0,
            Severity::MEDIUM => 0,
            Severity::LOW => 0,
            Severity::INFO => 0,
        ];
        foreach ($items as $item) {
            $counts[$item->severity->value]++;
        }

        $parts = [];
        foreach ($counts as $sev => $cnt) {
            if ($cnt > 0) {
                $parts[] = sprintf('%d %s', $cnt, $sev);
            }
        }

        return implode(', ', $parts);
    }

    private function formatLocation(Finding $finding): string
    {
        return $finding->line !== null
            ? sprintf('%s:%d', $finding->target, $finding->line)
            : $finding->target;
    }

    private function formatTags(Finding $finding): string
    {
        $tags = [];
        if ($finding->cwe !== null) {
            $tags[] = $finding->cwe;
        }
        if ($finding->owasp !== null) {
            $tags[] = 'OWASP ' . $finding->owasp;
        }

        return $tags !== [] ? ' [' . implode(' | ', $tags) . ']' : '';
    }

    private function formatTaintFlow(Finding $finding): ?string
    {
        $raw = $finding->metadata['taint_path'] ?? null;
        if (!is_array($raw)) {
            return null;
        }

        $hops = [];
        foreach ($raw as $hop) {
            $str = trim((string) $hop);
            if ($str !== '') {
                $hops[] = $str;
            }
        }

        if (count($hops) <= 1) {
            return null;
        }

        return implode(' -> ', $hops);
    }

    private function formatSuppressedFooter(ScanResult $result): string
    {
        if ($result->suppressedCount <= 0) {
            return 'suppressed: 0';
        }

        $parts = [];
        foreach (['inline', 'baseline', 'config'] as $source) {
            $count = (int) ($result->suppressedBreakdown[$source] ?? 0);
            if ($count > 0) {
                $parts[] = sprintf('%s: %d', $source, $count);
            }
        }

        if ($parts === []) {
            return sprintf('suppressed: %d', $result->suppressedCount);
        }

        return sprintf('suppressed: %d (%s)', $result->suppressedCount, implode(', ', $parts));
    }

    private function legacyPhpBanner(ScanResult $result): ?string
    {
        foreach ($result->findings as $finding) {
            if ($finding->ruleId !== 'PHP_RUNTIME_CVE') {
                continue;
            }
            $ver = $finding->metadata['php_version'] ?? null;
            if (is_string($ver) && preg_match('/^(\d+)\.(\d+)/', $ver, $m) === 1) {
                $major = (int) $m[1];
                $minor = (int) $m[2];
                if ($major < 8 || ($major === 8 && $minor < 2)) {
                    return sprintf(
                        'WARNING: Legacy PHP %s detected — upgrade to PHP 8.2+ (>= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1). Full scan results follow:',
                        $ver
                    );
                }
            }
        }

        return null;
    }

    private function severityBadge(Severity $severity): string
    {
        $label = '[' . strtoupper($severity->value) . ']';

        return $this->severityHeader($severity, $label);
    }

    private function severityHeader(Severity $severity, string $label): string
    {
        switch ($severity->value) {
            case Severity::CRITICAL:
                return $this->style($label, '1;37;41');
            case Severity::HIGH:
                return $this->style($label, '1;31');
            case Severity::MEDIUM:
                return $this->style($label, '1;33');
            case Severity::LOW:
                return $this->style($label, '1;34');
            default:
                return $this->style($label, '0;37');
        }
    }

    private function style(string $text, string $ansiCode): string
    {
        if (!$this->useColor) {
            return $text;
        }

        return sprintf("\033[%sm%s\033[0m", $ansiCode, $text);
    }
}
