<?php

declare(strict_types=1);

namespace SentinelAudit\Reporters;

use SentinelAudit\Core\ScanResult;
use SentinelAudit\Core\Severity;

final class CliReporter implements ReporterInterface
{
    private bool $useColor;

    public function __construct(bool $useColor = true)
    {
        $this->useColor = $useColor;
    }

    public function render(ScanResult $result): string
    {
        $out = [];
        $out[] = '';
        $out[] = $this->style('Sentinel Audit — Security Scan Report', '1;36');
        $out[] = str_repeat('─', 72);

        $eolBanner = $this->legacyPhpBanner($result);
        if ($eolBanner !== null) {
            $out[] = $this->style($eolBanner, '1;37;41');
            $out[] = str_repeat('─', 72);
        }

        if ($result->findings === []) {
            $out[] = $this->style('PASS: No vulnerabilities matched your active rules and severity threshold.', '1;32');
        } else {
            foreach ($result->findings as $idx => $finding) {
                $badge = $this->severityBadge($finding->severity);
                $location = $finding->line !== null
                    ? sprintf('%s:%d', $finding->target, $finding->line)
                    : $finding->target;

                $tags = [];
                if ($finding->cwe !== null) {
                    $tags[] = $finding->cwe;
                }
                if ($finding->owasp !== null) {
                    $tags[] = 'OWASP ' . $finding->owasp;
                }
                $tagStr = $tags !== [] ? ' [' . implode(' | ', $tags) . ']' : '';

                $out[] = sprintf(
                    '%d. %s %s %s',
                    $idx + 1,
                    $badge,
                    $this->style($finding->ruleId, '1'),
                    $this->style($finding->title . $tagStr, '0;37')
                );
                $out[] = sprintf('   Target:  %s (%s)', $this->style($location, '0;36'), $finding->category->value);
                $out[] = sprintf('   Detail:  %s', $finding->description);
                if ($finding->snippet !== null && $finding->snippet !== '') {
                    $out[] = sprintf('   Code:    %s', $this->style($finding->snippet, '0;33'));
                }
                if ($finding->remediation !== '') {
                    $out[] = sprintf('   Fix:     %s', $finding->remediation);
                }
                $out[] = '';
            }
        }

        if ($result->errors !== []) {
            $out[] = $this->style('Warnings / Collector Errors:', '1;33');
            foreach ($result->errors as $err) {
                $out[] = '  - ' . $err;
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
            'Scanned %d target(s) with %d active rule(s) in %.3fs (suppressed: %d)',
            $result->targetsScanned,
            $result->rulesExecuted,
            $result->durationSeconds,
            $result->suppressedCount
        );
        $out[] = '';

        return implode("\n", $out);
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
                        'WARNING: Legacy PHP %s detected — upgrade to PHP 8.2+ (>= 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13). Full scan results follow:',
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
