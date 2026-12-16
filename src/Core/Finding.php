<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

final class Finding
{
    public string $ruleId;
    public string $title;
    public string $description;
    public Severity $severity;
    public Category $category;
    public string $target;
    public ?int $line;
    public ?string $snippet;
    public string $remediation;
    public ?string $cwe;
    public ?string $owasp;
    /** @var array<string, mixed> */
    public array $metadata;

    /**
     * @param array<string, mixed> $metadata
     */
    public function __construct(
        string $ruleId,
        string $title,
        string $description,
        Severity $severity,
        Category $category,
        string $target,
        ?int $line = null,
        ?string $snippet = null,
        string $remediation = '',
        ?string $cwe = null,
        ?string $owasp = null,
        array $metadata = []
    ) {
        $this->ruleId = $ruleId;
        $this->title = $title;
        $this->description = $description;
        $this->severity = $severity;
        $this->category = $category;
        $this->target = $target;
        $this->line = $line;
        $this->snippet = $snippet;
        $this->remediation = $remediation;
        $this->cwe = $cwe;
        $this->owasp = $owasp;
        $this->metadata = $metadata;
    }

    public function withSeverity(Severity $severity): self
    {
        return new self(
            $this->ruleId,
            $this->title,
            $this->description,
            $severity,
            $this->category,
            $this->target,
            $this->line,
            $this->snippet,
            $this->remediation,
            $this->cwe,
            $this->owasp,
            $this->metadata
        );
    }

    public function fingerprint(): string
    {
        $normalizedTarget = str_replace('\\', '/', $this->target);
        $normalizedSnippet = preg_replace('/\s+/', ' ', trim((string) $this->snippet)) ?? '';

        return hash('sha256', implode('|', [
            $this->ruleId,
            $normalizedTarget,
            $normalizedSnippet !== '' ? $normalizedSnippet : (string) ($this->line ?? 0),
        ]));
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'rule_id' => $this->ruleId,
            'title' => $this->title,
            'description' => $this->description,
            'severity' => $this->severity->value,
            'category' => $this->category->value,
            'target' => $this->target,
            'line' => $this->line,
            'snippet' => $this->snippet,
            'remediation' => $this->remediation,
            'cwe' => $this->cwe,
            'owasp' => $this->owasp,
            'fingerprint' => $this->fingerprint(),
            'metadata' => $this->metadata,
        ];
    }
}
