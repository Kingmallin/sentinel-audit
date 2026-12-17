<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

use SentinelAudit\Config\RuleConfig;

abstract class AbstractRule implements RuleInterface
{
    public function cwe(): ?string
    {
        return null;
    }

    public function owasp(): ?string
    {
        return null;
    }

    protected function ruleConfig(ScanContext $context): RuleConfig
    {
        return $context->config->ruleConfig($this->id());
    }

    /**
     * @param mixed $default
     * @return mixed
     */
    protected function option(ScanContext $context, string $key, $default = null)
    {
        return $this->ruleConfig($context)->option($key, $default);
    }

    /**
     * @param array<string, mixed> $metadata
     */
    protected function finding(
        ScanTarget $target,
        string $description,
        string $remediation,
        ?int $line = null,
        ?string $snippet = null,
        ?Severity $severity = null,
        ?string $title = null,
        array $metadata = [],
        ?string $cweOverride = null,
        ?string $owaspOverride = null
    ): Finding {
        return new Finding(
            $this->id(),
            $title ?? $this->title(),
            $description,
            $severity ?? $this->defaultSeverity(),
            $this->category(),
            $target->relativePath,
            $line,
            $snippet !== null ? $this->truncateSnippet($snippet) : null,
            $remediation,
            $cweOverride ?? $this->cwe(),
            $owaspOverride ?? $this->owasp(),
            $metadata
        );
    }

    protected function truncateSnippet(string $snippet, int $maxLength = 180): string
    {
        $clean = trim(preg_replace('/\s+/', ' ', $snippet) ?? $snippet);
        $len = function_exists('mb_strlen') ? mb_strlen($clean, 'UTF-8') : strlen($clean);
        if ($len <= $maxLength) {
            return $clean;
        }

        $truncated = function_exists('mb_substr')
            ? mb_substr($clean, 0, $maxLength - 3, 'UTF-8')
            : substr($clean, 0, $maxLength - 3);

        return $truncated . '...';
    }
}
