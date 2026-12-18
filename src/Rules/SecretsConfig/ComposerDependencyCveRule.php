<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\SecretsConfig;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Consumes structured `composer audit --format=json` (and Packagist Security Advisories fallback)
 * results attached to ComposerAudit targets and reports known CVEs/advisories (and optionally
 * abandoned packages) with exact manifest line mapping (`composer.lock`,
 * `vendor/composer/installed.json`, or `composer.json`) and deterministic baseline fingerprints.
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
        return 'Reports Composer packages with known security advisories from `composer audit` or Packagist Security Advisories fallback results, mapping each advisory to its composer.lock, installed.json, or composer.json entry.';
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
        $auditSource = strtolower($this->stringField($auditData, '_source'));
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

                    $advisorySource = strtolower($this->stringField($advisory, '_sentinel_source'));
                    if ($advisorySource === '') {
                        $advisorySource = $auditSource;
                    }
                    $sentinelConstraint = $this->stringField($advisory, '_sentinel_constraint');
                    $sentinelInstalled = $this->stringField($advisory, '_sentinel_installed');
                    $isComposerJsonSource = $advisorySource === 'composer.json';

                    $line = $packageLines[strtolower($pkg)] ?? null;
                    $snippet = sprintf('"%s": %s (%s)', $pkg, $identifier, $shortAffected);

                    if ($isComposerJsonSource) {
                        $constraintNote = $sentinelConstraint !== ''
                            ? sprintf('detected from composer.json constraint "%s", no composer.lock present', $sentinelConstraint)
                            : 'detected from composer.json constraint, no composer.lock present';

                        $description = sprintf(
                            'Composer dependency "%s" (%s) is affected by %s (affected: %s): %s%s',
                            $pkg,
                            $constraintNote,
                            $identifier,
                            $shortAffected,
                            $title,
                            $link !== '' ? ' [' . $link . ']' : ''
                        );

                        $remediation = sprintf(
                            'Bump the version constraint for "%s" in composer.json to a patched release, generate a composer.lock (`composer update %s --with-all-dependencies`), and re-run `composer audit`.',
                            $pkg,
                            $pkg
                        );
                    } else {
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
                    }

                    $metadata = [
                        'package' => $pkg,
                        'advisory_id' => $advisoryId !== '' ? $advisoryId : null,
                        'cve' => $cve !== '' ? $cve : null,
                        'affected_versions' => $affectedVersions,
                        'link' => $link !== '' ? $link : null,
                        'reported_severity' => $rawSeverity !== '' ? $rawSeverity : null,
                    ];
                    if ($advisorySource !== '') {
                        $metadata['source'] = $advisorySource;
                    }
                    if ($sentinelConstraint !== '') {
                        $metadata['constraint'] = $sentinelConstraint;
                    }
                    if ($sentinelInstalled !== '') {
                        $metadata['installed_version'] = $sentinelInstalled;
                    }

                    $findings[] = $this->finding(
                        $target,
                        $description,
                        $remediation,
                        $line,
                        $snippet,
                        $severity,
                        null,
                        $metadata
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
     * Maps lowercase package names to 1-based line numbers for composer.lock,
     * vendor/composer/installed.json (`"name": "vendor/pkg"`), and composer.json
     * (`"vendor/pkg": "constraint"` inside `"require"` / `"require-dev"`).
     *
     * @return array<string, int>
     */
    private function indexPackageLines(ScanTarget $target): array
    {
        $base = strtolower(basename(str_replace('\\', '/', $target->relativePath)));
        $auditMeta = $target->metadata['composer_audit'] ?? null;
        $auditSource = is_array($auditMeta) ? strtolower($this->stringField($auditMeta, '_source')) : '';
        $isComposerJson = $base === 'composer.json' || $auditSource === 'composer.json';

        if ($isComposerJson) {
            return $this->indexComposerJsonPackageLines($target);
        }

        $map = [];
        foreach ($target->lines() as $index => $lineText) {
            if (preg_match_all('/"name"\s*:\s*"([^"]+)"/', $lineText, $matches) > 0) {
                foreach ($matches[1] as $rawPkg) {
                    $pkg = strtolower(str_replace('\\/', '/', trim($rawPkg)));
                    if ($pkg !== '' && !isset($map[$pkg])) {
                        $map[$pkg] = $index + 1;
                    }
                }
            }
        }

        return $map;
    }

    /**
     * Indexes `"vendor/pkg": "constraint"` entries inside `require` and `require-dev` blocks of composer.json.
     *
     * @return array<string, int>
     */
    private function indexComposerJsonPackageLines(ScanTarget $target): array
    {
        $map = [];
        $inRequireSection = false;
        $awaitingOpenBrace = false;
        $braceDepth = 0;

        foreach ($target->lines() as $index => $lineText) {
            $lineNum = $index + 1;
            $cursor = 0;
            $lineLen = strlen($lineText);

            while ($cursor < $lineLen) {
                if (!$inRequireSection) {
                    if ($awaitingOpenBrace) {
                        $openPos = strpos($lineText, '{', $cursor);
                        if ($openPos === false) {
                            break;
                        }
                        $awaitingOpenBrace = false;
                        $inRequireSection = true;
                        $braceDepth = 0;
                        $cursor = $openPos;
                    } elseif (preg_match('/"require(?:-dev)?"\s*:\s*/', $lineText, $secMatch, PREG_OFFSET_CAPTURE, $cursor) === 1) {
                        $afterColonPos = $secMatch[0][1] + strlen($secMatch[0][0]);
                        $openPos = strpos($lineText, '{', $afterColonPos);
                        if ($openPos === false) {
                            $awaitingOpenBrace = true;
                            break;
                        }
                        $inRequireSection = true;
                        $braceDepth = 0;
                        $cursor = $openPos;
                    } else {
                        break;
                    }
                }

                // Determine how much of this line belongs to the current require/require-dev object
                $segmentStart = $cursor;
                $segmentEnd = $lineLen;
                $inString = false;
                $escaped = false;

                for ($i = $cursor; $i < $lineLen; $i++) {
                    $ch = $lineText[$i];
                    if ($inString) {
                        if ($escaped) {
                            $escaped = false;
                        } elseif ($ch === '\\') {
                            $escaped = true;
                        } elseif ($ch === '"') {
                            $inString = false;
                        }
                        continue;
                    }
                    if ($ch === '"') {
                        $inString = true;
                        continue;
                    }
                    if ($ch === '{') {
                        $braceDepth++;
                    } elseif ($ch === '}') {
                        $braceDepth--;
                        if ($braceDepth <= 0) {
                            $inRequireSection = false;
                            $braceDepth = 0;
                            $segmentEnd = $i + 1;
                            break;
                        }
                    }
                }

                $scanSegment = substr($lineText, $segmentStart, $segmentEnd - $segmentStart);
                if (preg_match_all('/"([A-Za-z0-9_.-]+(?:\\\\\/|\/)[A-Za-z0-9_.-]+)"\s*:\s*"/', $scanSegment, $pkgMatches) > 0) {
                    foreach ($pkgMatches[1] as $rawPkg) {
                        $pkg = strtolower(str_replace('\\/', '/', trim($rawPkg)));
                        if ($pkg !== '' && !isset($map[$pkg])) {
                            $map[$pkg] = $lineNum;
                        }
                    }
                }

                $cursor = $segmentEnd;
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
