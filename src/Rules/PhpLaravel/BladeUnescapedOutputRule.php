<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class BladeUnescapedOutputRule extends AbstractRule
{
    private const SAFE_HELPER_PATTERNS = [
        '/\bcsrf_field\s*\(/i',
        '/\bmethod_field\s*\(/i',
        '/\bhtmlspecialchars\s*\(/i',
        '/\bhtmlentities\s*\(/i',
        '/\bpurifier::clean\s*\(/i',
        '/\bclean\s*\(/i',
        '/\be\s*\(/i',
        '/\bvite::/i',
        '/\bmix\s*\(/i',
        '/\basset\s*\(/i',
    ];

    public function id(): string
    {
        return 'BLADE_UNESCAPED_OUTPUT';
    }

    public function title(): string
    {
        return 'Unescaped Blade output ({!! ... !!}) or unsafe JSON inside <script> (XSS)';
    }

    public function description(): string
    {
        return 'Detects raw unescaped {!! ... !!} expressions in Blade templates, including json_encode() inside <script> blocks without JSON_HEX_TAG or with JSON_UNESCAPED_SLASHES.';
    }

    public function category(): Category
    {
        return Category::PhpLaravel;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::High;
    }

    public function cwe(): ?string
    {
        return 'CWE-79';
    }

    public function owasp(): ?string
    {
        return 'A03:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        return $target->language === 'blade';
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $findings = [];
        $customSafeHelpers = (array) $this->option($context, 'allowed_helpers', []);

        if (!preg_match_all('/\{!!\s*(.+?)\s*!!\}/s', $target->content, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            return [];
        }

        foreach ($matches as $match) {
            $expr = trim($match[1][0]);
            $offset = (int) $match[0][1];
            $line = $target->lineFromOffset($offset);

            // Skip static string literals
            if (preg_match('/^[\'"][^\$]*[\'"]$/', $expr) === 1) {
                continue;
            }

            // Special handling for json_encode(...) inside <script> tags
            if (preg_match('/\bjson_encode\s*\(/i', $expr) === 1) {
                $hasHexTag = stripos($expr, 'JSON_HEX_TAG') !== false;
                $hasUnescapedSlashes = stripos($expr, 'JSON_UNESCAPED_SLASHES') !== false;
                if (!$hasHexTag || $hasUnescapedSlashes) {
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf(
                            'Unescaped Blade "{!! %s !!}" outputs JSON without JSON_HEX_TAG (or with JSON_UNESCAPED_SLASHES), allowing "</script>" tag breakout XSS.',
                            $this->truncateSnippet($expr, 80)
                        ),
                        remediation: 'Use Laravel\'s @json($data) / Js::from($data) directive or pass JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP to json_encode() without JSON_UNESCAPED_SLASHES.',
                        line: $line,
                        snippet: $match[0][0],
                        severity: Severity::Medium,
                    );
                }
                continue;
            }

            $isAllowed = false;
            foreach (self::SAFE_HELPER_PATTERNS as $pattern) {
                if (preg_match($pattern, $expr) === 1) {
                    $isAllowed = true;
                    break;
                }
            }
            if (!$isAllowed) {
                $exprLower = strtolower($expr);
                foreach ($customSafeHelpers as $helper) {
                    if (str_contains($exprLower, strtolower((string) $helper))) {
                        $isAllowed = true;
                        break;
                    }
                }
            }
            if ($isAllowed) {
                continue;
            }

            $isDirectRequest = preg_match('/\$request\b|request\s*\(|\$_(?:GET|POST|REQUEST|COOKIE)\b/i', $expr) === 1;

            $findings[] = $this->finding(
                target: $target,
                description: sprintf(
                    'Unescaped Blade output "{!! %s !!}" bypasses HTML entity encoding%s (XSS vulnerability).',
                    $this->truncateSnippet($expr, 80),
                    $isDirectRequest ? ' directly on request input' : ''
                ),
                remediation: 'Use escaped {{ ... }} output by default, or sanitize trusted HTML strictly via HTMLPurifier before rendering with {!! !!}.',
                line: $line,
                snippet: $match[0][0],
                severity: $isDirectRequest ? Severity::Critical : Severity::High,
            );
        }

        return $findings;
    }
}
