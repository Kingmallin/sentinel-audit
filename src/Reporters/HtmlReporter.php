<?php

declare(strict_types=1);

namespace SentinelAudit\Reporters;

use SentinelAudit\Cli\Application;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\RuleExplainer;
use SentinelAudit\Core\RuleRegistry;
use SentinelAudit\Core\ScanResult;
use SentinelAudit\Core\Severity;

/**
 * Generates a 100% offline, self-contained HTML5 security dashboard with strict CSP,
 * zero external network assets, and safe DOM construction (textContent / createElement only).
 */
final class HtmlReporter implements ReporterInterface
{
    private ?RuleRegistry $registry;
    private RuleExplainer $explainer;

    public function __construct(?RuleRegistry $registry = null, ?RuleExplainer $explainer = null)
    {
        $this->registry = $registry;
        $this->explainer = $explainer ?? new RuleExplainer();
    }

    public function render(ScanResult $result): string
    {
        $counts = $result->countsBySeverity();
        $totalFindings = count($result->findings);
        $legacyBanner = $this->legacyPhpBanner($result);
        $generatedAt = gmdate('Y-m-d H:i:s') . ' UTC';

        $packs = [];
        $findingPayloads = [];
        $ruleDocCache = [];

        foreach ($result->findings as $index => $finding) {
            $packVal = $finding->category->value;
            if (!isset($packs[$packVal])) {
                $packs[$packVal] = $finding->category->label();
            }

            $taintPath = [];
            if (isset($finding->metadata['taint_path']) && is_array($finding->metadata['taint_path'])) {
                foreach ($finding->metadata['taint_path'] as $hop) {
                    $hopStr = trim((string) $hop);
                    if ($hopStr !== '') {
                        $taintPath[] = $hopStr;
                    }
                }
            }

            $safeExample = null;
            if ($this->registry !== null) {
                $ruleKey = strtoupper($finding->ruleId);
                if (!array_key_exists($ruleKey, $ruleDocCache)) {
                    $ruleDocCache[$ruleKey] = $this->explainer->explain($finding->ruleId, $this->registry);
                }
                if (is_array($ruleDocCache[$ruleKey]) && is_string($ruleDocCache[$ruleKey]['safe_example'])) {
                    $safeExample = $ruleDocCache[$ruleKey]['safe_example'];
                }
            }

            $findingPayloads[] = [
                'index' => $index + 1,
                'rule_id' => $finding->ruleId,
                'title' => $finding->title,
                'description' => $finding->description,
                'severity' => $finding->severity->value,
                'severity_weight' => $finding->severity->weight(),
                'category' => $packVal,
                'category_label' => $finding->category->label(),
                'target' => $finding->target,
                'line' => $finding->line,
                'snippet' => $finding->snippet,
                'remediation' => $finding->remediation,
                'cwe' => $finding->cwe,
                'cwe_url' => RuleExplainer::cweUrl($finding->cwe),
                'owasp' => $finding->owasp,
                'owasp_url' => RuleExplainer::owaspUrl($finding->owasp),
                'fingerprint' => $finding->fingerprint(),
                'taint_path' => $taintPath,
                'ignore_comment' => $this->ignoreCommentForFinding($finding),
                'safe_example' => $safeExample,
            ];
        }

        ksort($packs);

        $dataPayload = [
            'tool' => [
                'name' => 'sentinel-audit/sentinel-audit',
                'version' => Application::VERSION,
                'generated_at' => $generatedAt,
            ],
            'summary' => [
                'total_findings' => $totalFindings,
                'by_severity' => $counts,
                'by_category' => $result->countsByCategory(),
                'by_rule' => $result->countsByRule(),
                'targets_scanned' => $result->targetsScanned,
                'rules_executed' => $result->rulesExecuted,
                'suppressed' => $result->suppressedCount,
                'suppressed_breakdown' => $result->suppressedBreakdown,
                'duration_seconds' => $result->durationSeconds,
            ],
            'packs' => $packs,
            'findings' => $findingPayloads,
            'errors' => $result->errors,
        ];

        $jsonBlob = json_encode(
            $dataPayload,
            JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR
        );

        $svgBar = $this->renderSeveritySvgBar($counts, $totalFindings);
        $suppressionSummary = $this->formatSuppressionSummary($result);

        $bannerHtml = '';
        if ($legacyBanner !== null) {
            $bannerHtml = '<div class="legacy-banner" role="alert"><strong>Legacy Runtime Warning:</strong> '
                . $this->e($legacyBanner)
                . '</div>';
        }

        $errorsHtml = '';
        if ($result->errors !== []) {
            $items = '';
            foreach ($result->errors as $err) {
                $items .= '<li>' . $this->e($err) . '</li>';
            }
            $errorsHtml = '<section class="errors-panel" aria-label="Scanner Warnings"><h2>Warnings &amp; Collector Errors ('
                . count($result->errors)
                . ')</h2><ul>' . $items . '</ul></section>';
        }

        $packOptionsHtml = '<option value="all">All Packs (' . count($packs) . ')</option>';
        foreach ($packs as $packId => $packLabel) {
            $packOptionsHtml .= '<option value="' . $this->e($packId) . '">'
                . $this->e($packLabel . ' (' . $packId . ')')
                . '</option>';
        }

        $kpiHtml = $this->renderKpiCard('all', 'Total', $totalFindings, true)
            . $this->renderKpiCard(Severity::CRITICAL, 'Critical', $counts[Severity::CRITICAL], false)
            . $this->renderKpiCard(Severity::HIGH, 'High', $counts[Severity::HIGH], false)
            . $this->renderKpiCard(Severity::MEDIUM, 'Medium', $counts[Severity::MEDIUM], false)
            . $this->renderKpiCard(Severity::LOW, 'Low', $counts[Severity::LOW], false)
            . $this->renderKpiCard(Severity::INFO, 'Info', $counts[Severity::INFO], false);

        $css = $this->stylesheet();
        $js = $this->clientScript();
        $scriptBody = str_replace(["\r\n", "\r"], "\n", "\n{$js}\n");
        $scriptHash = base64_encode(hash('sha256', $scriptBody, true));
        $csp = "default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{$scriptHash}'; object-src 'none'; base-uri 'none'; form-action 'none';";

        $versionEsc = $this->e(Application::VERSION);
        $genEsc = $this->e($generatedAt);
        $targetsEsc = (string) $result->targetsScanned;
        $rulesEsc = (string) $result->rulesExecuted;
        $durationEsc = $this->e(sprintf('%.3fs', $result->durationSeconds));
        $suppEsc = $this->e($suppressionSummary);

        return "<!DOCTYPE html>\n"
            . "<html lang=\"en\" data-theme=\"light\">\n"
            . "<head>\n"
            . "<meta charset=\"utf-8\">\n"
            . "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
            . "<meta http-equiv=\"Content-Security-Policy\" content=\"{$csp}\">\n"
            . "<title>Sentinel Audit v{$versionEsc} — Security Scan Report</title>\n"
            . "<style>\n{$css}\n</style>\n"
            . "</head>\n"
            . "<body>\n"
            . "<div class=\"page\">\n"
            . "  <header class=\"topbar\">\n"
            . "    <div class=\"brand\">\n"
            . "      <div class=\"brand-mark\" aria-hidden=\"true\">\n"
            . "        <svg width=\"24\" height=\"24\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M12 2L4 5v6c0 5.55 3.84 10.74 8 12 4.16-1.26 8-6.45 8-12V5l-8-3z\"/><path d=\"M9 12l2 2 4-4\"/></svg>\n"
            . "      </div>\n"
            . "      <div>\n"
            . "        <h1>Sentinel Audit <span class=\"ver\">v{$versionEsc}</span></h1>\n"
            . "        <p class=\"subtitle\">Offline Security Scan Report &middot; Generated {$genEsc}</p>\n"
            . "      </div>\n"
            . "    </div>\n"
            . "    <div class=\"topbar-actions\">\n"
            . "      <button type=\"button\" id=\"theme-toggle\" class=\"btn\" aria-label=\"Toggle color theme\">Dark Mode</button>\n"
            . "    </div>\n"
            . "  </header>\n"
            . "  {$bannerHtml}\n"
            . "  <section class=\"kpi-grid\" aria-label=\"Severity Summary\">\n"
            . "    {$kpiHtml}\n"
            . "  </section>\n"
            . "  <section class=\"dist-panel\" aria-label=\"Severity Distribution\">\n"
            . "    <div class=\"dist-header\">\n"
            . "      <span class=\"dist-title\">Severity Distribution</span>\n"
            . "      <span id=\"visible-counter\" class=\"dist-meta\">{$totalFindings} of {$totalFindings} finding(s) shown</span>\n"
            . "    </div>\n"
            . "    {$svgBar}\n"
            . "  </section>\n"
            . "  <section class=\"controls\" role=\"search\" aria-label=\"Filter Findings\">\n"
            . "    <div class=\"control-grow\">\n"
            . "      <label class=\"sr-only\" for=\"search-input\">Search findings</label>\n"
            . "      <input id=\"search-input\" type=\"search\" class=\"input\" placeholder=\"Search by rule ID, file path, CWE, code snippet, or remediation...\" autocomplete=\"off\">\n"
            . "    </div>\n"
            . "    <div>\n"
            . "      <label class=\"sr-only\" for=\"pack-filter\">Filter by pack</label>\n"
            . "      <select id=\"pack-filter\" class=\"select\">{$packOptionsHtml}</select>\n"
            . "    </div>\n"
            . "    <div class=\"group-switcher\" role=\"group\" aria-label=\"Group findings by\">\n"
            . "      <button type=\"button\" class=\"seg-btn active\" data-group=\"flat\">Flat</button>\n"
            . "      <button type=\"button\" class=\"seg-btn\" data-group=\"rule\">Rule</button>\n"
            . "      <button type=\"button\" class=\"seg-btn\" data-group=\"file\">File</button>\n"
            . "      <button type=\"button\" class=\"seg-btn\" data-group=\"severity\">Severity</button>\n"
            . "    </div>\n"
            . "    <div class=\"expand-actions\">\n"
            . "      <button type=\"button\" id=\"expand-all\" class=\"btn\">Expand All</button>\n"
            . "      <button type=\"button\" id=\"collapse-all\" class=\"btn\">Collapse All</button>\n"
            . "    </div>\n"
            . "  </section>\n"
            . "  <main id=\"findings-root\" class=\"findings-root\" aria-live=\"polite\"></main>\n"
            . "  <noscript><div class=\"empty-state\">Enable JavaScript to interactively filter and inspect the {$totalFindings} finding(s) embedded in this offline report.</div></noscript>\n"
            . "  {$errorsHtml}\n"
            . "  <footer class=\"footer\">\n"
            . "    <div class=\"footer-stats\">\n"
            . "      <span><strong>Targets scanned:</strong> {$targetsEsc}</span>\n"
            . "      <span><strong>Active rules:</strong> {$rulesEsc}</span>\n"
            . "      <span><strong>Duration:</strong> {$durationEsc}</span>\n"
            . "      <span><strong>Suppressed:</strong> {$suppEsc}</span>\n"
            . "    </div>\n"
            . "    <div class=\"footer-note\">sentinel-audit/sentinel-audit v{$versionEsc} &middot; Self-contained offline report</div>\n"
            . "  </footer>\n"
            . "</div>\n"
            . "<script type=\"application/json\" id=\"sentinel-data\">{$jsonBlob}</script>\n"
            . "<script>{$scriptBody}</script>\n"
            . "</body>\n"
            . "</html>\n";
    }

    private function renderKpiCard(string $key, string $label, int $count, bool $active): string
    {
        $activeClass = $active ? ' active' : '';
        $pressed = $active ? 'true' : 'false';

        return '<button type="button" class="kpi-card kpi-' . $this->e($key) . $activeClass . '" data-severity="'
            . $this->e($key) . '" aria-pressed="' . $pressed . '">'
            . '<span class="kpi-label">' . $this->e($label) . '</span>'
            . '<span class="kpi-value">' . $count . '</span>'
            . '</button>';
    }

    /**
     * @param array<string, int> $counts
     */
    private function renderSeveritySvgBar(array $counts, int $total): string
    {
        $width = 1000;
        $height = 18;

        if ($total === 0) {
            return '<svg class="dist-svg" viewBox="0 0 ' . $width . ' ' . $height . '" role="img" aria-label="Zero vulnerabilities found">'
                . '<rect x="0" y="0" width="' . $width . '" height="' . $height . '" rx="9" fill="#16a34a"></rect>'
                . '</svg>';
        }

        $palette = [
            Severity::CRITICAL => '#dc2626',
            Severity::HIGH => '#ea580c',
            Severity::MEDIUM => '#d97706',
            Severity::LOW => '#2563eb',
            Severity::INFO => '#64748b',
        ];

        $rects = '';
        $cursor = 0.0;
        $order = [Severity::CRITICAL, Severity::HIGH, Severity::MEDIUM, Severity::LOW, Severity::INFO];
        $activeSegments = [];
        foreach ($order as $sev) {
            if (($counts[$sev] ?? 0) > 0) {
                $activeSegments[] = $sev;
            }
        }

        $lastIndex = count($activeSegments) - 1;
        $minSegWidth = 4.0;
        $reservedWidth = count($activeSegments) * $minSegWidth;
        $scalableWidth = max(0.0, (float) $width - $reservedWidth);

        foreach ($activeSegments as $i => $sev) {
            $count = $counts[$sev];
            $remaining = max(0.0, (float) $width - $cursor);
            if ($remaining <= 0.0) {
                break;
            }

            $segWidth = ($i === $lastIndex)
                ? $remaining
                : min($remaining, $minSegWidth + (($count / $total) * $scalableWidth));
            $clampedWidth = max(0.0, min($segWidth, $remaining));

            $xStr = sprintf('%.2f', min($cursor, (float) $width));
            $wStr = sprintf('%.2f', $clampedWidth);
            $color = $palette[$sev];
            $pct = sprintf('%.1f%%', ($count / $total) * 100);

            $rects .= '<rect x="' . $xStr . '" y="0" width="' . $wStr . '" height="' . $height . '" fill="' . $color . '">'
                . '<title>' . $this->e(strtoupper($sev) . ': ' . $count . ' (' . $pct . ')') . '</title>'
                . '</rect>';

            $cursor += $clampedWidth;
        }

        return '<svg class="dist-svg" viewBox="0 0 ' . $width . ' ' . $height . '" role="img" aria-label="Severity distribution bar">'
            . '<defs><clipPath id="dist-clip"><rect x="0" y="0" width="' . $width . '" height="' . $height . '" rx="9"/></clipPath></defs>'
            . '<g clip-path="url(#dist-clip)">' . $rects . '</g>'
            . '</svg>';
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
                        'Legacy PHP %s detected — upgrade to PHP 8.2+ (>= 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1).',
                        $ver
                    );
                }
            }
        }

        return null;
    }

    private function formatSuppressionSummary(ScanResult $result): string
    {
        if ($result->suppressedCount <= 0) {
            return '0';
        }

        $parts = [];
        foreach (['inline', 'baseline', 'config'] as $key) {
            $val = (int) ($result->suppressedBreakdown[$key] ?? 0);
            if ($val > 0) {
                $parts[] = $key . ': ' . $val;
            }
        }

        if ($parts === []) {
            return (string) $result->suppressedCount;
        }

        return sprintf('%d (%s)', $result->suppressedCount, implode(', ', $parts));
    }

    private function ignoreCommentForFinding(Finding $finding): ?string
    {
        $id = $finding->ruleId;
        $lowerTarget = strtolower($finding->target);

        // Inline comments are not valid for live HTTP URLs, runtime targets, JSON/lockfiles, or binary artifacts
        if (
            $finding->category->value === Category::LIVE_HTTP
            || str_starts_with($lowerTarget, 'http://')
            || str_starts_with($lowerTarget, 'https://')
            || str_starts_with($lowerTarget, 'runtime://')
            || str_starts_with($lowerTarget, 'laravel://')
            || str_starts_with($lowerTarget, 'composer-audit://')
            || str_ends_with($lowerTarget, '.json')
            || str_ends_with($lowerTarget, '.lock')
            || str_ends_with($lowerTarget, '.map')
            || str_ends_with($lowerTarget, '.sqlite')
            || str_ends_with($lowerTarget, '.sqlite3')
            || str_ends_with($lowerTarget, '.pem')
            || str_ends_with($lowerTarget, '.key')
            || str_ends_with($lowerTarget, '.crt')
        ) {
            return null;
        }

        if (str_ends_with($lowerTarget, '.blade.php')) {
            return sprintf('{{-- sentinel-ignore: %s -- verified safe --}}', $id);
        }

        if (
            $finding->category->value === Category::FORMS_DB
            || str_ends_with($lowerTarget, '.html')
            || str_ends_with($lowerTarget, '.htm')
            || str_ends_with($lowerTarget, '.shtml')
            || str_ends_with($lowerTarget, '.xhtml')
        ) {
            return sprintf('<!-- sentinel-ignore: %s -- verified safe -->', $id);
        }

        $base = basename($lowerTarget);
        if (
            $base === '.env'
            || str_starts_with($base, '.env.')
            || str_ends_with($base, '.yml')
            || str_ends_with($base, '.yaml')
            || str_ends_with($base, '.ini')
            || str_ends_with($base, '.conf')
            || $base === '.htaccess'
            || str_starts_with($base, 'dockerfile')
        ) {
            return sprintf('# sentinel-ignore: %s -- verified safe', $id);
        }

        return sprintf('// sentinel-ignore: %s -- verified safe', $id);
    }

    private function e(string $value): string
    {
        return htmlspecialchars($this->sanitizeUtf8($value), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    private function sanitizeUtf8(string $value): string
    {
        if ($value === '') {
            return '';
        }

        if (function_exists('mb_scrub')) {
            return mb_scrub($value, 'UTF-8');
        }

        if (function_exists('iconv')) {
            $clean = @iconv('UTF-8', 'UTF-8//IGNORE', $value);
            if (is_string($clean)) {
                return $clean;
            }
        }

        if (preg_match('//u', $value) === 1) {
            return $value;
        }

        return preg_replace('/[\x80-\xFF]/', '?', $value) ?? '';
    }

    private function stylesheet(): string
    {
        return <<<'CSS'
:root {
  --bg: #f8fafc;
  --surface: #ffffff;
  --surface-alt: #f1f5f9;
  --border: #e2e8f0;
  --border-strong: #cbd5e1;
  --text: #0f172a;
  --text-muted: #475569;
  --code-bg: #0f172a;
  --code-text: #e2e8f0;
  --accent: #0284c7;
  --crit: #dc2626;
  --crit-bg: #fef2f2;
  --high: #ea580c;
  --high-bg: #fff7ed;
  --med: #b45309;
  --med-bg: #fffbeb;
  --low: #2563eb;
  --low-bg: #eff6ff;
  --info: #475569;
  --info-bg: #f1f5f9;
  --pass: #15803d;
  --pass-bg: #f0fdf4;
  --radius: 10px;
}
html[data-theme="dark"] {
  --bg: #0b1120;
  --surface: #111827;
  --surface-alt: #1e293b;
  --border: #1f2937;
  --border-strong: #334155;
  --text: #f1f5f9;
  --text-muted: #94a3b8;
  --code-bg: #020617;
  --code-text: #e2e8f0;
  --accent: #38bdf8;
  --crit: #f87171;
  --crit-bg: #450a0a;
  --high: #fb923c;
  --high-bg: #431407;
  --med: #fbbf24;
  --med-bg: #451a03;
  --low: #60a5fa;
  --low-bg: #172554;
  --info: #cbd5e1;
  --info-bg: #1e293b;
  --pass: #4ade80;
  --pass-bg: #052e16;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
.page { max-width: 1220px; margin: 0 auto; padding: 24px 20px 48px; }
.sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0,0,0,0); border: 0; }
.topbar {
  display: flex; align-items: center; justify-content: space-between; gap: 16px;
  padding-bottom: 18px; border-bottom: 1px solid var(--border); margin-bottom: 20px;
}
.brand { display: flex; align-items: center; gap: 14px; }
.brand-mark {
  width: 42px; height: 42px; border-radius: 10px; background: var(--surface);
  border: 1px solid var(--border-strong); color: var(--accent);
  display: flex; align-items: center; justify-content: center; flex-shrink: 0;
}
.topbar h1 { margin: 0; font-size: 1.35rem; font-weight: 700; letter-spacing: -0.02em; }
.ver { font-size: 0.78rem; font-weight: 600; color: var(--accent); background: var(--surface-alt); padding: 2px 8px; border-radius: 999px; vertical-align: middle; margin-left: 4px; }
.subtitle { margin: 2px 0 0; font-size: 0.85rem; color: var(--text-muted); }
.legacy-banner {
  background: #991b1b; color: #ffffff; padding: 12px 16px; border-radius: var(--radius);
  margin-bottom: 18px; font-size: 0.92rem; border: 1px solid #dc2626;
}
.kpi-grid {
  display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 10px; margin-bottom: 16px;
}
@media (max-width: 820px) { .kpi-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
@media (max-width: 480px) { .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
.kpi-card {
  appearance: none; text-align: left; cursor: pointer;
  background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  padding: 14px 16px; color: var(--text); display: flex; flex-direction: column; gap: 4px;
  transition: border-color 0.15s ease, transform 0.1s ease;
}
.kpi-card:hover { border-color: var(--border-strong); transform: translateY(-1px); }
.kpi-card.active { border-color: var(--accent); box-shadow: 0 0 0 2px color-mix(in srgb, var(--accent) 25%, transparent); }
.kpi-label { font-size: 0.74rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.06em; color: var(--text-muted); }
.kpi-value { font-size: 1.7rem; font-weight: 700; font-variant-numeric: tabular-nums; line-height: 1.1; }
.kpi-critical .kpi-value { color: var(--crit); }
.kpi-high .kpi-value { color: var(--high); }
.kpi-medium .kpi-value { color: var(--med); }
.kpi-low .kpi-value { color: var(--low); }
.kpi-info .kpi-value { color: var(--info); }
.dist-panel {
  background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  padding: 14px 16px; margin-bottom: 16px;
}
.dist-header { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 10px; font-size: 0.85rem; }
.dist-title { font-weight: 600; }
.dist-meta { color: var(--text-muted); font-variant-numeric: tabular-nums; }
.dist-svg { width: 100%; height: 14px; display: block; border-radius: 9px; overflow: hidden; }
.controls {
  display: flex; flex-wrap: wrap; gap: 10px; align-items: center;
  background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  padding: 12px; margin-bottom: 18px;
}
.control-grow { flex: 1 1 260px; }
.input, .select {
  width: 100%; padding: 8px 12px; font-size: 0.88rem; border-radius: 7px;
  border: 1px solid var(--border-strong); background: var(--bg); color: var(--text);
}
.select { width: auto; min-width: 180px; }
.group-switcher { display: inline-flex; border: 1px solid var(--border-strong); border-radius: 7px; overflow: hidden; }
.seg-btn {
  appearance: none; border: 0; border-right: 1px solid var(--border-strong);
  background: var(--bg); color: var(--text-muted); padding: 7px 12px; font-size: 0.82rem; font-weight: 600; cursor: pointer;
}
.seg-btn:last-child { border-right: 0; }
.seg-btn.active { background: var(--accent); color: #ffffff; }
.expand-actions { display: flex; gap: 6px; }
.btn {
  appearance: none; border: 1px solid var(--border-strong); background: var(--surface);
  color: var(--text); border-radius: 7px; padding: 7px 12px; font-size: 0.82rem; font-weight: 600; cursor: pointer;
}
.btn:hover { background: var(--surface-alt); }
.group-section { margin-bottom: 20px; }
.group-heading {
  display: flex; align-items: center; justify-content: space-between; gap: 12px;
  padding: 10px 14px; background: var(--surface-alt); border: 1px solid var(--border);
  border-radius: var(--radius); margin-bottom: 10px; font-weight: 700; font-size: 0.92rem;
}
.group-count { font-size: 0.78rem; font-weight: 600; color: var(--text-muted); }
.finding-card {
  background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  margin-bottom: 10px; overflow: hidden;
}
.finding-card[open] { border-color: var(--border-strong); }
.finding-summary {
  list-style: none; cursor: pointer; padding: 13px 16px;
  display: flex; flex-wrap: wrap; align-items: center; gap: 10px;
}
.finding-summary::-webkit-details-marker { display: none; }
.badge {
  display: inline-flex; align-items: center; font-size: 0.72rem; font-weight: 700;
  text-transform: uppercase; letter-spacing: 0.04em; padding: 3px 8px; border-radius: 6px;
}
.sev-critical { color: var(--crit); background: var(--crit-bg); border: 1px solid color-mix(in srgb, var(--crit) 35%, transparent); }
.sev-high { color: var(--high); background: var(--high-bg); border: 1px solid color-mix(in srgb, var(--high) 35%, transparent); }
.sev-medium { color: var(--med); background: var(--med-bg); border: 1px solid color-mix(in srgb, var(--med) 35%, transparent); }
.sev-low { color: var(--low); background: var(--low-bg); border: 1px solid color-mix(in srgb, var(--low) 35%, transparent); }
.sev-info { color: var(--info); background: var(--info-bg); border: 1px solid color-mix(in srgb, var(--info) 35%, transparent); }
.rule-id { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.84rem; font-weight: 700; }
.finding-title { font-size: 0.9rem; font-weight: 600; flex: 1 1 220px; }
.finding-loc {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.8rem; color: var(--accent); background: var(--surface-alt);
  padding: 2px 8px; border-radius: 6px; word-break: break-all;
}
.pack-pill { font-size: 0.74rem; color: var(--text-muted); background: var(--surface-alt); padding: 2px 8px; border-radius: 999px; }
.finding-body {
  padding: 14px 16px 16px; border-top: 1px solid var(--border); display: flex; flex-direction: column; gap: 12px;
}
.meta-row { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; }
.meta-links { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.ext-link {
  font-size: 0.78rem; font-weight: 600; color: var(--accent); text-decoration: none;
  border: 1px solid var(--border-strong); padding: 3px 9px; border-radius: 6px; background: var(--bg);
}
.ext-link:hover { text-decoration: underline; }
.section-label { font-size: 0.74rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: var(--text-muted); margin-bottom: 4px; }
.detail-text { margin: 0; font-size: 0.9rem; }
.code-block {
  margin: 0; padding: 11px 14px; border-radius: 8px; background: var(--code-bg); color: var(--code-text);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.82rem;
  overflow-x: auto; white-space: pre-wrap; word-break: break-word;
}
.taint-flow { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.taint-hop {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.78rem;
  background: var(--surface-alt); border: 1px solid var(--border-strong); padding: 3px 8px; border-radius: 6px;
}
.taint-arrow { color: var(--text-muted); font-weight: 700; }
.remediation-box {
  background: var(--surface-alt); border-left: 3px solid var(--accent); padding: 10px 14px; border-radius: 0 8px 8px 0;
  font-size: 0.88rem;
}
.empty-state {
  background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  padding: 36px 20px; text-align: center; color: var(--text-muted);
}
.empty-state.pass { border-color: color-mix(in srgb, var(--pass) 45%, transparent); background: var(--pass-bg); color: var(--pass); font-weight: 600; }
.errors-panel {
  margin-top: 20px; background: var(--med-bg); border: 1px solid color-mix(in srgb, var(--med) 45%, transparent);
  border-radius: var(--radius); padding: 14px 16px;
}
.errors-panel h2 { margin: 0 0 8px; font-size: 0.92rem; color: var(--med); }
.errors-panel ul { margin: 0; padding-left: 18px; font-size: 0.85rem; }
.footer {
  margin-top: 28px; padding-top: 16px; border-top: 1px solid var(--border);
  display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px;
  font-size: 0.82rem; color: var(--text-muted);
}
.footer-stats { display: flex; flex-wrap: wrap; gap: 16px; }
.copy-btn { font-size: 0.76rem; padding: 4px 10px; }
@media print {
  html, html[data-theme="dark"] {
    --bg: #ffffff; --surface: #ffffff; --surface-alt: #f8fafc; --border: #cbd5e1;
    --border-strong: #94a3b8; --text: #0f172a; --text-muted: #475569;
    --code-bg: #f1f5f9; --code-text: #0f172a;
  }
  .controls, .topbar-actions, .copy-btn { display: none !important; }
  .finding-card { break-inside: avoid; }
  .page { max-width: none; padding: 0; }
}
CSS;
    }

    private function clientScript(): string
    {
        return <<<'JS'
(function () {
  'use strict';

  var dataEl = document.getElementById('sentinel-data');
  var root = document.getElementById('findings-root');
  var searchInput = document.getElementById('search-input');
  var packSelect = document.getElementById('pack-filter');
  var counterEl = document.getElementById('visible-counter');
  var themeBtn = document.getElementById('theme-toggle');
  var expandBtn = document.getElementById('expand-all');
  var collapseBtn = document.getElementById('collapse-all');

  if (!dataEl || !root) {
    return;
  }

  var report = JSON.parse(dataEl.textContent || '{}');
  var allFindings = Array.isArray(report.findings) ? report.findings : [];

  var state = {
    severity: 'all',
    pack: 'all',
    query: '',
    groupBy: 'flat'
  };

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (typeof text === 'string') {
      node.textContent = text;
    }
    return node;
  }

  function safeHttpsUrl(url) {
    if (typeof url !== 'string') {
      return null;
    }
    var trimmed = url.trim();
    if (trimmed.indexOf('https://') !== 0) {
      return null;
    }
    return trimmed;
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    if (themeBtn) {
      themeBtn.textContent = theme === 'dark' ? 'Light Mode' : 'Dark Mode';
    }
    try {
      window.localStorage.setItem('sentinel_report_theme', theme);
    } catch (err) {
      // Ignore storage errors under strict file:// or sandboxed CSP
    }
  }

  (function initTheme() {
    var saved = null;
    try {
      saved = window.localStorage.getItem('sentinel_report_theme');
    } catch (err) {
      saved = null;
    }
    if (saved === 'dark' || saved === 'light') {
      applyTheme(saved);
    } else if (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) {
      applyTheme('dark');
    } else {
      applyTheme('light');
    }
  })();

  if (themeBtn) {
    themeBtn.addEventListener('click', function () {
      var cur = document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
      applyTheme(cur === 'dark' ? 'light' : 'dark');
    });
  }

  function copyText(text, button) {
    var original = button.textContent;
    function markCopied() {
      button.textContent = 'Copied!';
      window.setTimeout(function () {
        button.textContent = original;
      }, 1500);
    }
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(text).then(markCopied, function () {
        fallbackCopy(text, markCopied);
      });
    } else {
      fallbackCopy(text, markCopied);
    }
  }

  function fallbackCopy(text, onDone) {
    var area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', 'readonly');
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand('copy');
    } catch (err) {
      // Clipboard blocked
    }
    document.body.removeChild(area);
    onDone();
  }

  function filterFindings() {
    var q = state.query.trim().toLowerCase();
    return allFindings.filter(function (f) {
      if (state.severity !== 'all' && f.severity !== state.severity) {
        return false;
      }
      if (state.pack !== 'all' && f.category !== state.pack) {
        return false;
      }
      if (q !== '') {
        var hay = [
          f.rule_id || '',
          f.title || '',
          f.target || '',
          f.cwe || '',
          f.owasp || '',
          f.description || '',
          f.snippet || '',
          f.remediation || '',
          f.category || ''
        ].join(' ').toLowerCase();
        if (hay.indexOf(q) === -1) {
          return false;
        }
      }
      return true;
    });
  }

  function buildFindingCard(f) {
    var card = el('details', 'finding-card');
    var summary = el('summary', 'finding-summary');

    summary.appendChild(el('span', 'badge sev-' + f.severity, String(f.severity || 'info').toUpperCase()));
    summary.appendChild(el('span', 'rule-id', f.rule_id || ''));
    summary.appendChild(el('span', 'finding-title', f.title || ''));

    var locText = f.line ? (f.target + ':' + f.line) : (f.target || '');
    summary.appendChild(el('span', 'finding-loc', locText));
    summary.appendChild(el('span', 'pack-pill', f.category || ''));
    card.appendChild(summary);

    var body = el('div', 'finding-body');

    var metaRow = el('div', 'meta-row');
    var links = el('div', 'meta-links');

    var cweHref = safeHttpsUrl(f.cwe_url);
    if (f.cwe && cweHref) {
      var cweLink = el('a', 'ext-link', f.cwe);
      cweLink.href = cweHref;
      cweLink.target = '_blank';
      cweLink.rel = 'noopener noreferrer';
      links.appendChild(cweLink);
    } else if (f.cwe) {
      links.appendChild(el('span', 'pack-pill', f.cwe));
    }

    var owaspHref = safeHttpsUrl(f.owasp_url);
    if (f.owasp && owaspHref) {
      var owaspLink = el('a', 'ext-link', 'OWASP ' + f.owasp);
      owaspLink.href = owaspHref;
      owaspLink.target = '_blank';
      owaspLink.rel = 'noopener noreferrer';
      links.appendChild(owaspLink);
    } else if (f.owasp) {
      links.appendChild(el('span', 'pack-pill', 'OWASP ' + f.owasp));
    }

    metaRow.appendChild(links);

    if (f.ignore_comment) {
      var copyBtn = el('button', 'btn copy-btn', 'Copy ignore comment');
      copyBtn.type = 'button';
      copyBtn.title = f.ignore_comment;
      copyBtn.addEventListener('click', function () {
        copyText(f.ignore_comment, copyBtn);
      });
      metaRow.appendChild(copyBtn);
    }

    body.appendChild(metaRow);

    if (f.description) {
      var descWrap = el('div', '');
      descWrap.appendChild(el('div', 'section-label', 'Details'));
      descWrap.appendChild(el('p', 'detail-text', f.description));
      body.appendChild(descWrap);
    }

    if (Array.isArray(f.taint_path) && f.taint_path.length > 1) {
      var flowWrap = el('div', '');
      flowWrap.appendChild(el('div', 'section-label', 'Taint Flow (' + f.taint_path.length + ' hops)'));
      var flowRow = el('div', 'taint-flow');
      f.taint_path.forEach(function (hop, idx) {
        if (idx > 0) {
          flowRow.appendChild(el('span', 'taint-arrow', '->'));
        }
        flowRow.appendChild(el('span', 'taint-hop', String(hop)));
      });
      flowWrap.appendChild(flowRow);
      body.appendChild(flowWrap);
    }

    if (f.snippet) {
      var codeWrap = el('div', '');
      codeWrap.appendChild(el('div', 'section-label', 'Code Snippet'));
      var pre = el('pre', 'code-block');
      pre.appendChild(el('code', '', f.snippet));
      codeWrap.appendChild(pre);
      body.appendChild(codeWrap);
    }

    if (f.remediation) {
      var remWrap = el('div', '');
      remWrap.appendChild(el('div', 'section-label', 'Remediation'));
      remWrap.appendChild(el('div', 'remediation-box', f.remediation));
      body.appendChild(remWrap);
    }

    if (f.safe_example) {
      var safeWrap = el('div', '');
      safeWrap.appendChild(el('div', 'section-label', 'Safe Example'));
      var safePre = el('pre', 'code-block');
      safePre.appendChild(el('code', '', f.safe_example));
      safeWrap.appendChild(safePre);
      body.appendChild(safeWrap);
    }

    card.appendChild(body);
    return card;
  }

  function render() {
    var filtered = filterFindings();
    root.textContent = '';

    if (counterEl) {
      counterEl.textContent = filtered.length + ' of ' + allFindings.length + ' finding(s) shown';
    }

    if (allFindings.length === 0) {
      root.appendChild(el('div', 'empty-state pass', 'PASS: No vulnerabilities matched your active rules and severity threshold.'));
      return;
    }

    if (filtered.length === 0) {
      root.appendChild(el('div', 'empty-state', 'No findings match the current filter criteria.'));
      return;
    }

    if (state.groupBy === 'flat') {
      filtered.forEach(function (f) {
        root.appendChild(buildFindingCard(f));
      });
      return;
    }

    var groups = new Map();
    filtered.forEach(function (f) {
      var key = '';
      if (state.groupBy === 'rule') {
        key = String(f.rule_id || '');
      } else if (state.groupBy === 'file') {
        key = String(f.target || '');
      } else {
        key = String(f.severity || 'info').toLowerCase();
      }
      if (!groups.has(key)) {
        groups.set(key, []);
      }
      groups.get(key).push(f);
    });

    function maxSeverityWeight(items) {
      var maxW = 0;
      items.forEach(function (item) {
        var w = Number(item.severity_weight || 0);
        if (w > maxW) {
          maxW = w;
        }
      });
      return maxW;
    }

    var severityOrder = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
    var entries = Array.from(groups.entries());

    if (state.groupBy === 'severity') {
      entries.sort(function (a, b) {
        return (severityOrder[b[0]] || 0) - (severityOrder[a[0]] || 0);
      });
    } else {
      entries.sort(function (a, b) {
        var maxDiff = maxSeverityWeight(b[1]) - maxSeverityWeight(a[1]);
        if (maxDiff !== 0) {
          return maxDiff;
        }
        if (b[1].length !== a[1].length) {
          return b[1].length - a[1].length;
        }
        return a[0].localeCompare(b[0]);
      });
    }

    entries.forEach(function (entry) {
      var key = entry[0];
      var items = entry[1].slice();
      var groupLabel = key;

      if (state.groupBy === 'rule') {
        var lead = items[0];
        items.forEach(function (it) {
          if (Number(it.severity_weight || 0) > Number(lead.severity_weight || 0)) {
            lead = it;
          }
        });
        groupLabel = key + (lead && lead.title ? (' — ' + lead.title) : '');
      } else if (state.groupBy === 'file') {
        items.sort(function (a, b) {
          var lineDiff = Number(a.line || 0) - Number(b.line || 0);
          if (lineDiff !== 0) {
            return lineDiff;
          }
          var sevDiff = Number(b.severity_weight || 0) - Number(a.severity_weight || 0);
          if (sevDiff !== 0) {
            return sevDiff;
          }
          return String(a.rule_id || '').localeCompare(String(b.rule_id || ''));
        });
      } else {
        groupLabel = key.toUpperCase();
      }

      var section = el('section', 'group-section');
      var heading = el('div', 'group-heading');
      heading.appendChild(el('span', '', groupLabel));
      heading.appendChild(el('span', 'group-count', items.length + ' finding(s)'));
      section.appendChild(heading);

      items.forEach(function (f) {
        section.appendChild(buildFindingCard(f));
      });
      root.appendChild(section);
    });
  }

  var kpiButtons = document.querySelectorAll('.kpi-card');
  kpiButtons.forEach(function (btn) {
    btn.addEventListener('click', function () {
      var sev = btn.getAttribute('data-severity') || 'all';
      state.severity = (state.severity === sev && sev !== 'all') ? 'all' : sev;
      kpiButtons.forEach(function (other) {
        var isActive = (other.getAttribute('data-severity') || 'all') === state.severity;
        other.classList.toggle('active', isActive);
        other.setAttribute('aria-pressed', isActive ? 'true' : 'false');
      });
      render();
    });
  });

  if (searchInput) {
    searchInput.addEventListener('input', function () {
      state.query = searchInput.value || '';
      render();
    });
  }

  if (packSelect) {
    packSelect.addEventListener('change', function () {
      state.pack = packSelect.value || 'all';
      render();
    });
  }

  var groupButtons = document.querySelectorAll('.seg-btn');
  groupButtons.forEach(function (btn) {
    btn.addEventListener('click', function () {
      state.groupBy = btn.getAttribute('data-group') || 'flat';
      groupButtons.forEach(function (other) {
        other.classList.toggle('active', other === btn);
      });
      render();
    });
  });

  if (expandBtn) {
    expandBtn.addEventListener('click', function () {
      root.querySelectorAll('details.finding-card').forEach(function (d) {
        d.open = true;
      });
    });
  }

  if (collapseBtn) {
    collapseBtn.addEventListener('click', function () {
      root.querySelectorAll('details.finding-card').forEach(function (d) {
        d.open = false;
      });
    });
  }

  render();
})();
JS;
    }
}
