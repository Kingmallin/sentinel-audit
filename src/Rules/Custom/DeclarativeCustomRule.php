<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\Custom;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Allows teams to declare custom security policy rules directly inside sentinel.json or sentinel.php
 * without writing PHP code. Supports 4 rule types:
 *  - "regex"       : matches a regex pattern across selected languages / live HTML
 *  - "html_input"  : flags HTML/Blade/Vue/Live inputs matching name_pattern / value_pattern / type
 *  - "env_policy"  : enforces min_length or forbidden_values on configured env key patterns
 *  - "http_header" : requires or forbids specific HTTP headers on live URL scans
 */
final class DeclarativeCustomRule extends AbstractRule
{
    private string $id;
    private string $title;
    private string $description;
    private Severity $severity;
    private string $type;
    private string $remediation;
    private ?string $cwe;
    private ?string $owasp;

    /** @var list<string> */
    private array $languages;

    /** @var array<string, mixed> */
    private array $definition;

    /**
     * @param array<string, mixed> $definition
     */
    public function __construct(array $definition)
    {
        $this->definition = $definition;
        $this->id = strtoupper((string) ($definition['id'] ?? 'CUSTOM_RULE'));
        $this->title = (string) ($definition['title'] ?? $this->id);
        $this->description = (string) ($definition['description'] ?? 'Custom security policy violation.');
        $this->severity = isset($definition['severity']) && is_string($definition['severity'])
            ? Severity::fromString($definition['severity'])
            : Severity::Medium;
        $this->type = strtolower((string) ($definition['type'] ?? 'regex'));
        $this->remediation = (string) ($definition['remediation'] ?? 'Review and address this custom security policy finding.');
        $this->cwe = isset($definition['cwe']) && is_string($definition['cwe']) ? $definition['cwe'] : null;
        $this->owasp = isset($definition['owasp']) && is_string($definition['owasp']) ? $definition['owasp'] : null;
        $this->languages = isset($definition['languages']) && is_array($definition['languages'])
            ? array_values(array_map(static fn (mixed $l): string => strtolower((string) $l), $definition['languages']))
            : [];
    }

    public function id(): string
    {
        return $this->id;
    }

    public function title(): string
    {
        return $this->title;
    }

    public function description(): string
    {
        return $this->description;
    }

    public function category(): Category
    {
        return Category::Custom;
    }

    public function defaultSeverity(): Severity
    {
        return $this->severity;
    }

    public function cwe(): ?string
    {
        return $this->cwe;
    }

    public function owasp(): ?string
    {
        return $this->owasp;
    }

    public function isEnabledByDefinition(): bool
    {
        return !isset($this->definition['enabled']) || (bool) $this->definition['enabled'];
    }

    public function supports(ScanTarget $target): bool
    {
        if (!$this->isEnabledByDefinition()) {
            return false;
        }

        return match ($this->type) {
            'html_input' => in_array($target->language, ['html', 'blade', 'vue', 'php'], true) || $target->isLive(),
            'env_policy' => $target->language === 'env',
            'http_header' => $target->isLive() && ($target->metadata['probe_kind'] ?? 'page') === 'page',
            default => $this->languages === []
                || in_array('*', $this->languages, true)
                || in_array(strtolower($target->language), $this->languages, true)
                || ($target->isLive() && in_array('live', $this->languages, true)),
        };
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        return match ($this->type) {
            'html_input' => $this->analyzeHtmlInput($target, $context),
            'env_policy' => $this->analyzeEnvPolicy($target, $context),
            'http_header' => $this->analyzeHttpHeader($target),
            default => $this->analyzeRegex($target),
        };
    }

    /**
     * @return list<Finding>
     */
    private function analyzeRegex(ScanTarget $target): array
    {
        $pattern = (string) ($this->definition['pattern'] ?? '');
        if ($pattern === '') {
            return [];
        }

        $findings = [];
        if (@preg_match_all($pattern, $target->content, $matches, PREG_OFFSET_CAPTURE)) {
            foreach ($matches[0] as $match) {
                $line = $target->lineFromOffset((int) $match[1]);
                $findings[] = $this->finding(
                    target: $target,
                    description: $this->description,
                    remediation: $this->remediation,
                    line: $line,
                    snippet: $target->lineAt($line) ?? $match[0],
                );
            }
        }

        return $findings;
    }

    /**
     * @return list<Finding>
     */
    private function analyzeHtmlInput(ScanTarget $target, ScanContext $context): array
    {
        $html = $target->content;
        $lineOffset = 0;
        if ($target->language === 'vue') {
            $doc = $context->vueParser->parse($target->content);
            if ($doc->template === null) {
                return [];
            }
            $html = $doc->template;
            $lineOffset = $doc->templateStartLine - 1;
        }

        $namePattern = (string) ($this->definition['name_pattern'] ?? '');
        $valuePattern = (string) ($this->definition['value_pattern'] ?? '');
        $typeFilter = isset($this->definition['input_type']) ? strtolower((string) $this->definition['input_type']) : null;

        $findings = [];
        foreach ($context->htmlParser->parse($html, $lineOffset) as $form) {
            foreach ($form->inputs as $input) {
                if ($typeFilter !== null && strtolower($input->type) !== $typeFilter) {
                    continue;
                }
                if ($namePattern !== '' && @preg_match($namePattern, $input->name) !== 1) {
                    continue;
                }
                if ($valuePattern !== '' && @preg_match($valuePattern, $input->value) !== 1) {
                    continue;
                }

                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('%s (matched input name="%s", value="%s").', $this->description, $input->name, $input->value),
                    remediation: $this->remediation,
                    line: $input->line ?? $form->line,
                    snippet: $input->rawSnippet,
                );
            }
        }

        return $findings;
    }

    /**
     * @return list<Finding>
     */
    private function analyzeEnvPolicy(ScanTarget $target, ScanContext $context): array
    {
        $keyPattern = (string) ($this->definition['key_pattern'] ?? '');
        if ($keyPattern === '') {
            return [];
        }

        $minLength = isset($this->definition['min_length']) ? (int) $this->definition['min_length'] : null;
        $forbiddenValues = array_map('strtolower', (array) ($this->definition['forbidden_values'] ?? []));
        $requiredRegex = isset($this->definition['must_match']) ? (string) $this->definition['must_match'] : null;

        $findings = [];
        foreach ($context->envParser->parse($target->content) as $entry) {
            if (@preg_match($keyPattern, $entry->key) !== 1) {
                continue;
            }

            $violated = false;
            $reason = '';

            if ($minLength !== null && strlen($entry->value) < $minLength) {
                $violated = true;
                $reason = sprintf('value length %d is below minimum %d', strlen($entry->value), $minLength);
            } elseif ($forbiddenValues !== [] && in_array(strtolower($entry->value), $forbiddenValues, true)) {
                $violated = true;
                $reason = 'value matches a forbidden policy value';
            } elseif ($requiredRegex !== null && $requiredRegex !== '' && @preg_match($requiredRegex, $entry->value) !== 1) {
                $violated = true;
                $reason = 'value does not match required format policy';
            }

            if ($violated) {
                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('%s (%s: %s).', $this->description, $entry->key, $reason),
                    remediation: $this->remediation,
                    line: $entry->line,
                    snippet: $entry->key . '=***',
                );
            }
        }

        return $findings;
    }

    /**
     * @return list<Finding>
     */
    private function analyzeHttpHeader(ScanTarget $target): array
    {
        $headers = $target->metadata['headers'] ?? [];
        if (!is_array($headers)) {
            return [];
        }

        $header = strtolower((string) ($this->definition['header'] ?? ''));
        if ($header === '') {
            return [];
        }

        $mode = strtolower((string) ($this->definition['mode'] ?? 'required'));
        $exists = isset($headers[$header]) && trim((string) $headers[$header]) !== '';

        if ($mode === 'required' && !$exists) {
            return [$this->finding(
                target: $target,
                description: sprintf('%s (missing header "%s").', $this->description, $header),
                remediation: $this->remediation,
            )];
        }

        if ($mode === 'forbidden' && $exists) {
            return [$this->finding(
                target: $target,
                description: sprintf('%s (forbidden header "%s" present).', $this->description, $header),
                remediation: $this->remediation,
                snippet: sprintf('%s: %s', $header, (string) $headers[$header]),
            )];
        }

        return [];
    }
}
