<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\FormsDb;

use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class FormMissingCsrfRule extends AbstractFormRule
{
    public function id(): string
    {
        return 'FORM_MISSING_CSRF';
    }

    public function title(): string
    {
        return 'State-changing HTML form missing CSRF token';
    }

    public function description(): string
    {
        return 'Detects POST/PUT/PATCH/DELETE forms that do not include a CSRF protection token (@csrf, csrf_field(), or hidden _token field).';
    }

    public function defaultSeverity(): Severity
    {
        return Severity::High;
    }

    public function cwe(): ?string
    {
        return 'CWE-352';
    }

    public function owasp(): ?string
    {
        return 'A01:2021';
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $findings = [];

        foreach ($this->extractForms($target, $context) as $form) {
            if ($form->isImplicit || !$form->isStateChanging()) {
                continue;
            }

            // Skip Vue forms intercepted via @submit.prevent when using Axios/Sanctum header tokens unless configured otherwise
            $isJsIntercepted = isset($form->attributes['@submit.prevent'])
                || isset($form->attributes['v-on:submit.prevent']);
            if ($isJsIntercepted && !(bool) $this->option($context, 'flag_js_intercepted_forms', false)) {
                continue;
            }

            if ($form->hasCsrfToken) {
                continue;
            }

            $findings[] = $this->finding(
                target: $target,
                description: sprintf(
                    'Form using HTTP method %s (action="%s") has no visible CSRF token (@csrf / _token input).',
                    $form->normalizedMethod(),
                    $form->action !== '' ? $form->action : '(self)'
                ),
                remediation: 'Add @csrf inside Blade forms or include a server-verified anti-CSRF token field (and verify it via CSRF middleware) on all state-changing forms.',
                line: $form->line,
                snippet: $form->rawSnippet,
            );
        }

        return $findings;
    }
}
