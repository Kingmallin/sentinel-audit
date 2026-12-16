<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\LiveHttp;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Checks safe reflected-XSS canary probe results collected by LiveHttpCollector
 * to verify whether GET query parameters reflect unescaped HTML/attribute delimiters.
 */
final class LiveReflectedXssRule extends AbstractRule
{
    public function id(): string
    {
        return 'LIVE_REFLECTED_XSS';
    }

    public function title(): string
    {
        return 'Reflected XSS: unescaped HTML or quote delimiters reflected in live response';
    }

    public function description(): string
    {
        return 'Checks whether inert HTML/quote probe tokens sent via GET query parameters reflect unescaped in the live HTML response body or attributes.';
    }

    public function category(): Category
    {
        return Category::LiveHttp;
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
        return $target->isLive() && ($target->metadata['probe_kind'] ?? '') === 'xss_probe';
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $canary = (string) ($target->metadata['canary'] ?? '');
        $param = (string) ($target->metadata['probe_param'] ?? '');
        $url = (string) ($target->metadata['url'] ?? $target->identifier);

        if ($canary === '' || $target->content === '') {
            return [];
        }

        // Detect either unescaped tag reflection OR unescaped double/single-quote attribute breakout
        $hasRawTag = str_contains($target->content, $canary);
        $marker = (string) ($target->metadata['canary_marker'] ?? '');
        $hasAttrQuoteBreakout = $marker !== '' && preg_match('/' . preg_quote($marker, '/') . '["\']/', $target->content) === 1;

        if (!$hasRawTag && !$hasAttrQuoteBreakout) {
            return [];
        }

        return [$this->finding(
            target: $target,
            description: sprintf(
                'GET parameter "%s" on %s reflects unescaped %s directly into the HTML response (Reflected XSS).',
                $param,
                $url,
                $hasRawTag ? 'HTML tag/quote characters' : 'attribute quote characters (attribute breakout XSS)'
            ),
            remediation: 'Context-encode all reflected parameters with htmlspecialchars($val, ENT_QUOTES | ENT_SUBSTITUTE, "UTF-8") and enforce a strict Content-Security-Policy.',
            snippet: sprintf('GET %s (param "%s" reflected unescaped)', $url, $param),
            severity: Severity::High,
            metadata: ['param' => $param],
        )];
    }
}
