<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

final readonly class Finding
{
    /**
     * @param array<string, mixed> $metadata
     */
    public function __construct(
        public string $ruleId,
        public string $title,
        public string $description,
        public Severity $severity,
        public Category $category,
        public string $target,
        public ?int $line = null,
        public ?string $snippet = null,
        public string $remediation = '',
        public ?string $cwe = null,
        public ?string $owasp = null,
        public array $metadata = [],
    ) {
    }

    public function withSeverity(Severity $severity): self
    {
        return new self(
            ruleId: $this->ruleId,
            title: $this->title,
            description: $this->description,
            severity: $severity,
            category: $this->category,
            target: $this->target,
            line: $this->line,
            snippet: $this->snippet,
            remediation: $this->remediation,
            cwe: $this->cwe,
            owasp: $this->owasp,
            metadata: $this->metadata,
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
