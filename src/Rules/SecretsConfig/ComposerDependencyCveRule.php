<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\SecretsConfig;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Consumes structured `composer audit --format=json` results attached to ComposerAudit
 * targets and reports known CVEs/advisories (and optionally abandoned packages) with
 * exact composer.lock line mapping and deterministic baseline fingerprints.
 */
final class ComposerDependencyCveRule extends AbstractRule
{
    public function id(): string
    {
        return 'COMPOSER_DEPENDENCY_CVE';
    }

    public function title(): string
    {
        return 'Vulnerable Composer dependency (known CVE / security advisory)';
    }

    public function description(): string
    {
        return 'Reports Composer packages with known security advisories from `composer audit` results, mapping each advisory to its composer.lock entry.';
    }

    public function category(): Category
    {
        return Category::secretsConfig();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::high();
    }

    public function cwe(): ?string
    {
        return 'CWE-1395';
    }

    public function owasp(): ?string
    {
        return 'A06:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        return $target->isComposerAudit();
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $auditData = $target->metadata['composer_audit'] ?? null;
        if (!is_array($auditData)) {
            return [];
        }

        $packageLines = $this->indexPackageLines($target);
        $findings = [];

        $advisories = $auditData['advisories'] ?? [];
        if (is_array($advisories)) {
            foreach ($advisories as $pkgKey => $entries) {
                if (!is_array($entries)) {
                    continue;
                }

                // Handle both standard `['vendor/pkg' => [advisory, ...]]` and flat advisory items
                $list = $this->isSingleAdvisory($entries) ? [$entries] : $entries;

                foreach ($list as $advisory) {
                    if (!is_array($advisory)) {
                        continue;
                    }

                    $pkg = $this->stringField($advisory, 'packageName');
                    if ($pkg === '' && is_string($pkgKey)) {
                        $pkg = trim($pkgKey);
                    }
                    if ($pkg === '') {
                        $pkg = 'unknown/package';
                    }

                    $advisoryId = $this->stringField($advisory, 'advisoryId');
                    $cve = $this->stringField($advisory, 'cve');
                    $identifier = $cve !== '' ? $cve : ($advisoryId !== '' ? $advisoryId : 'UNKNOWN-ADVISORY');
                    $affectedVersions = $this->stringField($advisory, 'affectedVersions');
                    if ($affectedVersions === '') {
                        $affectedVersions = '*';
                    }

                    $title = $this->stringField($advisory, 'title');
                    if ($title === '') {
                        $title = 'Known security vulnerability';
                    }

                    $link = $this->stringField($advisory, 'link');
                    $rawSeverity = strtolower($this->stringField($advisory, 'severity'));
                    $severity = $this->mapSeverity($rawSeverity);

                    $shortAffected = strlen($affectedVersions) > 64
                        ? substr($affectedVersions, 0, 61) . '...'
                        : $affectedVersions;

                    $line = $packageLines[strtolower($pkg)] ?? null;
                    $snippet = sprintf('"%s": %s (%s)', $pkg, $identifier, $shortAffected);

                    $description = sprintf(
                        'Composer dependency "%s" is affected by %s (affected: %s): %s%s',
                        $pkg,
                        $identifier,
                        $shortAffected,
                        $title,
                        $link !== '' ? ' [' . $link . ']' : ''
                    );

                    $remediation = sprintf(
                        'Upgrade "%s" to a patched release (`composer update %s --with-all-dependencies`) and re-run `composer audit`.',
                        $pkg,
                        $pkg
                    );

                    $findings[] = $this->finding(
                        $target,
                        $description,
                        $remediation,
                        $line,
                        $snippet,
                        $severity,
                        null,
                        [
                            'package' => $pkg,
                            'advisory_id' => $advisoryId !== '' ? $advisoryId : null,
                            'cve' => $cve !== '' ? $cve : null,
                            'affected_versions' => $affectedVersions,
                            'link' => $link !== '' ? $link : null,
                            'reported_severity' => $rawSeverity !== '' ? $rawSeverity : null,
                        ]
                    );
                }
            }
        }

        $reportAbandoned = $this->option($context, 'report_abandoned', false) === true;
        $abandoned = $auditData['abandoned'] ?? [];
        if ($reportAbandoned && is_array($abandoned)) {
            foreach ($abandoned as $pkg => $replacement) {
                if (!is_string($pkg) || trim($pkg) === '') {
                    continue;
                }
                $pkg = trim($pkg);
                $replacementName = is_string($replacement) ? trim($replacement) : '';
                $line = $packageLines[strtolower($pkg)] ?? null;
                $snippet = sprintf('"%s": abandoned', $pkg);

                $description = $replacementName !== ''
                    ? sprintf('Composer dependency "%s" is marked abandoned; maintainers recommend migrating to "%s".', $pkg, $replacementName)
                    : sprintf('Composer dependency "%s" is marked abandoned with no suggested replacement and no longer receives security updates.', $pkg);

                $remediation = $replacementName !== ''
                    ? sprintf('Migrate from abandoned package "%s" to "%s".', $pkg, $replacementName)
                    : sprintf('Remove or replace the abandoned package "%s" with an actively maintained alternative.', $pkg);

                $findings[] = $this->finding(
                    $target,
                    $description,
                    $remediation,
                    $line,
                    $snippet,
                    Severity::info(),
                    sprintf('Abandoned Composer dependency "%s"', $pkg),
                    [
                        'package' => $pkg,
                        'abandoned' => true,
                        'replacement' => $replacementName !== '' ? $replacementName : null,
                    ]
                );
            }
        }

        return $findings;
    }

    /**
     * @return array<string, int>
     */
    private function indexPackageLines(ScanTarget $target): array
    {
        $map = [];
        foreach ($target->lines() as $index => $lineText) {
            if (preg_match('/"name"\s*:\s*"([^"]+)"/', $lineText, $matches) === 1) {
                $pkg = strtolower(trim($matches[1]));
                if ($pkg !== '' && !isset($map[$pkg])) {
                    $map[$pkg] = $index + 1;
                }
            }
        }

        return $map;
    }

    /**
     * @param array<mixed> $candidate
     */
    private function isSingleAdvisory(array $candidate): bool
    {
        return isset($candidate['advisoryId'])
            || isset($candidate['cve'])
            || isset($candidate['packageName'])
            || isset($candidate['title']);
    }

    /**
     * @param array<mixed> $data
     */
    private function stringField(array $data, string $key): string
    {
        if (!isset($data[$key]) || !is_string($data[$key])) {
            return '';
        }

        return trim($data[$key]);
    }

    private function mapSeverity(string $raw): Severity
    {
        switch ($raw) {
            case 'critical':
                return Severity::critical();
            case 'high':
                return Severity::high();
            case 'medium':
            case 'moderate':
                return Severity::medium();
            case 'low':
                return Severity::low();
            default:
                return Severity::high();
        }
    }
}
