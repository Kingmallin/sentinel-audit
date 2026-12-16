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
        array $metadata = []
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
            $this->cwe(),
            $this->owasp(),
            $metadata
        );
    }

    protected function truncateSnippet(string $snippet, int $maxLength = 180): string
    {
        $clean = trim(preg_replace('/\s+/', ' ', $snippet) ?? $snippet);
        if (mb_strlen($clean) <= $maxLength) {
            return $clean;
        }

        return mb_substr($clean, 0, $maxLength - 3) . '...';
    }
}
