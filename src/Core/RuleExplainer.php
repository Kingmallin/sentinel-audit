<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

use SentinelAudit\Config\Config;

/**
 * Loads structured rule documentation by combining RuleRegistry metadata and active Config
 * status with bundled markdown docs in docs/vulnerabilities/{pack}.md.
 */
final class RuleExplainer
{
    /** @var array<string, string> */
    private const OWASP_2021_URLS = [
        'A01:2021' => 'https://owasp.org/Top10/A01_2021-Broken_Access_Control/',
        'A02:2021' => 'https://owasp.org/Top10/A02_2021-Cryptographic_Failures/',
        'A03:2021' => 'https://owasp.org/Top10/A03_2021-Injection/',
        'A04:2021' => 'https://owasp.org/Top10/A04_2021-Insecure_Design/',
        'A05:2021' => 'https://owasp.org/Top10/A05_2021-Security_Misconfiguration/',
        'A06:2021' => 'https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/',
        'A07:2021' => 'https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/',
        'A08:2021' => 'https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/',
        'A09:2021' => 'https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/',
        'A10:2021' => 'https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/',
    ];

    /** @var array<string, array<string, array{what_it_catches: ?string, vulnerable_example: ?string, safe_example: ?string}>> */
    private array $docCache = [];

    /**
     * @return array{
     *   id: string,
     *   title: string,
     *   category: string,
     *   category_label: string,
     *   severity: string,
     *   enabled: bool,
     *   cwe: ?string,
     *   cwe_url: ?string,
     *   owasp: ?string,
     *   owasp_url: ?string,
     *   description: string,
     *   what_it_catches: string,
     *   vulnerable_example: ?string,
     *   safe_example: ?string,
     *   ignore_example: string,
     *   options: array<string, mixed>
     * }|null
     */
    public function explain(
        string $ruleId,
        RuleRegistry $registry,
        ?Config $config = null,
        ?string $docsDir = null
    ): ?array {
        $rule = $registry->get(trim($ruleId));
        if ($rule === null) {
            return null;
        }

        $id = $rule->id();
        $category = $rule->category();
        $resolvedDocsDir = $docsDir ?? (dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'docs' . DIRECTORY_SEPARATOR . 'vulnerabilities');
        $docEntry = $this->loadRuleDocSection($resolvedDocsDir, $category->value, $id);

        $enabled = $config !== null ? $config->isRuleEnabled($rule) : true;
        $ruleCfg = $config !== null ? $config->ruleConfig($id) : null;
        $severity = ($ruleCfg !== null && $ruleCfg->severityOverride !== null)
            ? $ruleCfg->severityOverride->value
            : $rule->defaultSeverity()->value;

        $starterTemplate = Config::starterTemplate();
        $defaultOptions = [];
        if (isset($starterTemplate['rules'][$id]['options']) && is_array($starterTemplate['rules'][$id]['options'])) {
            $defaultOptions = $starterTemplate['rules'][$id]['options'];
        }
        $activeOptions = $ruleCfg !== null ? $ruleCfg->options : [];
        $options = $activeOptions !== [] ? array_replace($defaultOptions, $activeOptions) : $defaultOptions;

        $cwe = $rule->cwe();
        $owasp = $rule->owasp();

        return [
            'id' => $id,
            'title' => $rule->title(),
            'category' => $category->value,
            'category_label' => $category->label(),
            'severity' => $severity,
            'enabled' => $enabled,
            'cwe' => $cwe,
            'cwe_url' => self::cweUrl($cwe),
            'owasp' => $owasp,
            'owasp_url' => self::owaspUrl($owasp),
            'description' => $rule->description(),
            'what_it_catches' => ($docEntry !== null && $docEntry['what_it_catches'] !== null && $docEntry['what_it_catches'] !== '')
                ? $docEntry['what_it_catches']
                : $rule->description(),
            'vulnerable_example' => $docEntry !== null ? $docEntry['vulnerable_example'] : null,
            'safe_example' => $docEntry !== null ? $docEntry['safe_example'] : null,
            'ignore_example' => self::ignoreExampleForRule($rule),
            'options' => $options,
        ];
    }

    /**
     * Suggest closest registered rule IDs for a mistyped or unknown rule identifier using levenshtein().
     *
     * @return list<string>
     */
    public function suggestClosest(string $unknownId, RuleRegistry $registry, int $limit = 3): array
    {
        $needle = strtoupper(trim($unknownId));
        if ($limit <= 0) {
            return [];
        }

        $scored = [];
        foreach ($registry->all() as $rule) {
            $candidate = strtoupper($rule->id());
            $distance = levenshtein($needle, $candidate);
            $isSubstring = $needle !== '' && (str_contains($candidate, $needle) || str_contains($needle, $candidate));

            if ($distance <= 3) {
                $tier = 0;
            } elseif ($isSubstring) {
                $tier = 1;
            } else {
                $tier = 2;
            }

            $scored[] = [
                'id' => $rule->id(),
                'tier' => $tier,
                'distance' => $distance,
            ];
        }

        usort($scored, static function (array $a, array $b): int {
            if ($a['tier'] !== $b['tier']) {
                return $a['tier'] <=> $b['tier'];
            }
            if ($a['distance'] !== $b['distance']) {
                return $a['distance'] <=> $b['distance'];
            }

            return strcmp($a['id'], $b['id']);
        });

        $suggestions = [];
        foreach (array_slice($scored, 0, $limit) as $item) {
            $suggestions[] = $item['id'];
        }

        return $suggestions;
    }

    public static function cweUrl(?string $cwe): ?string
    {
        if ($cwe === null || trim($cwe) === '') {
            return null;
        }

        if (preg_match('/CWE-(\d+)/i', $cwe, $m) === 1) {
            return sprintf('https://cwe.mitre.org/data/definitions/%s.html', $m[1]);
        }

        return null;
    }

    public static function owaspUrl(?string $owasp): ?string
    {
        if ($owasp === null || trim($owasp) === '') {
            return null;
        }

        $normalized = strtoupper(trim($owasp));
        if (isset(self::OWASP_2021_URLS[$normalized])) {
            return self::OWASP_2021_URLS[$normalized];
        }

        if (preg_match('/(A\d{2}:2021)/i', $normalized, $m) === 1) {
            $code = strtoupper($m[1]);
            if (isset(self::OWASP_2021_URLS[$code])) {
                return self::OWASP_2021_URLS[$code];
            }
        }

        return 'https://owasp.org/Top10/';
    }

    public static function ignoreExampleForRule(RuleInterface $rule): string
    {
        $id = $rule->id();
        $pack = $rule->category()->value;

        if ($pack === Category::FORMS_DB) {
            return sprintf('<!-- sentinel-ignore: %s -- verified safe -->', $id);
        }

        if (str_starts_with(strtoupper($id), 'BLADE_')) {
            return sprintf('{{-- sentinel-ignore: %s -- sanitized output --}}', $id);
        }

        if ($pack === Category::LIVE_HTTP) {
            return sprintf('sentinel.json: "ignore_rules": ["%s"]', $id);
        }

        return sprintf('// sentinel-ignore: %s -- reason', $id);
    }

    /**
     * @return array{what_it_catches: ?string, vulnerable_example: ?string, safe_example: ?string}|null
     */
    private function loadRuleDocSection(string $docsDir, string $pack, string $ruleId): ?array
    {
        $filePath = rtrim($docsDir, '/\\') . DIRECTORY_SEPARATOR . $pack . '.md';
        $cacheKey = $filePath;

        if (!isset($this->docCache[$cacheKey])) {
            $this->docCache[$cacheKey] = $this->parsePackDocFile($filePath);
        }

        return $this->docCache[$cacheKey][strtoupper($ruleId)] ?? null;
    }

    /**
     * @return array<string, array{what_it_catches: ?string, vulnerable_example: ?string, safe_example: ?string}>
     */
    private function parsePackDocFile(string $filePath): array
    {
        if (!is_file($filePath)) {
            return [];
        }

        $raw = @file_get_contents($filePath);
        if (!is_string($raw) || $raw === '') {
            return [];
        }

        $sections = [];
        $pattern = '/^##\s+`([A-Z0-9_]+)`\s*$/m';
        if (!preg_match_all($pattern, $raw, $matches, PREG_OFFSET_CAPTURE)) {
            return [];
        }

        $count = count($matches[0]);
        for ($i = 0; $i < $count; $i++) {
            $id = strtoupper($matches[1][$i][0]);
            $startOffset = (int) $matches[0][$i][1] + strlen($matches[0][$i][0]);
            $endOffset = ($i + 1 < $count) ? (int) $matches[0][$i + 1][1] : strlen($raw);
            $body = substr($raw, $startOffset, $endOffset - $startOffset);

            $sections[$id] = [
                'what_it_catches' => $this->extractWhatItCatches($body),
                'vulnerable_example' => $this->extractSubSectionExample($body, 'Vulnerable'),
                'safe_example' => $this->extractSubSectionExample($body, 'Safe'),
            ];
        }

        return $sections;
    }

    private function extractWhatItCatches(string $sectionBody): ?string
    {
        $lines = preg_split('/\R/', $sectionBody) ?: [];
        $capturing = false;
        $captured = [];

        foreach ($lines as $line) {
            if (!$capturing) {
                if (preg_match('/^-\s+\*\*What it catches:\*\*\s*(.*)$/i', trim($line), $m) === 1) {
                    $capturing = true;
                    if (trim($m[1]) !== '') {
                        $captured[] = trim($m[1]);
                    }
                }
                continue;
            }

            // Capture indented sub-bullets belonging to "What it catches"
            if (preg_match('/^\s{2,}-\s+(.+)$/', $line, $m) === 1) {
                $captured[] = '  - ' . trim($m[1]);
                continue;
            }

            if (trim($line) === '') {
                break;
            }

            // Next top-level bullet or heading ends capture
            if (preg_match('/^(?:-|###|---)/', ltrim($line)) === 1) {
                break;
            }

            $captured[] = trim($line);
        }

        if ($captured === []) {
            return null;
        }

        return implode("\n", $captured);
    }

    private function extractSubSectionExample(string $sectionBody, string $heading): ?string
    {
        $pattern = '/^###\s+' . preg_quote($heading, '/') . '\b[^\n]*\R(.*?)(?=^###\s+|^---\s*$|\z)/ims';
        if (preg_match($pattern, $sectionBody, $m) !== 1) {
            return null;
        }

        $subBody = trim($m[1]);
        if ($subBody === '') {
            return null;
        }

        if (preg_match_all('/```[a-zA-Z0-9_-]*\R(.*?)```/s', $subBody, $codeMatches) && $codeMatches[1] !== []) {
            $blocks = [];
            foreach ($codeMatches[1] as $block) {
                $trimmed = rtrim($block, "\r\n");
                if ($trimmed !== '') {
                    $blocks[] = $trimmed;
                }
            }
            if ($blocks !== []) {
                return implode("\n\n", $blocks);
            }
        }

        return $subBody;
    }
}
