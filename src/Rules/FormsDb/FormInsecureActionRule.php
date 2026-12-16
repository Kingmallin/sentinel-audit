<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\FormsDb;

use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class FormInsecureActionRule extends AbstractFormRule
{
    public function id(): string
    {
        return 'FORM_INSECURE_ACTION';
    }

    public function title(): string
    {
        return 'Form submits over insecure HTTP or javascript: URI';
    }

    public function description(): string
    {
        return 'Detects forms whose action URL uses unencrypted http:// (outside localhost) or dangerous javascript: schemes.';
    }

    public function defaultSeverity(): Severity
    {
        return Severity::High;
    }

    public function cwe(): ?string
    {
        return 'CWE-319';
    }

    public function owasp(): ?string
    {
        return 'A02:2021';
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $findings = [];
        $allowLocalhost = (bool) $this->option($context, 'allow_localhost', true);

        foreach ($this->extractForms($target, $context) as $form) {
            if ($form->isImplicit || $form->action === '') {
                continue;
            }

            $actionLower = strtolower(trim($form->action));

            if (str_starts_with($actionLower, 'javascript:')) {
                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('Form uses a dangerous "javascript:" URI in action="%s".', $form->action),
                    remediation: 'Use a proper server URL in form action and bind client-side handlers cleanly with event listeners.',
                    line: $form->line,
                    snippet: $form->rawSnippet,
                    severity: Severity::High,
                );
                continue;
            }

            if (str_starts_with($actionLower, 'http://')) {
                $host = strtolower((string) parse_url($form->action, PHP_URL_HOST));
                if ($allowLocalhost && in_array($host, ['localhost', '127.0.0.1', '::1'], true)) {
                    continue;
                }

                $hasPassword = false;
                foreach ($form->inputs as $input) {
                    if ($input->isPassword()) {
                        $hasPassword = true;
                        break;
                    }
                }

                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf(
                        'Form submits data%s over unencrypted HTTP (%s).',
                        $hasPassword ? ' (including password credentials)' : '',
                        $form->action
                    ),
                    remediation: 'Submit all forms over HTTPS (https://) or relative paths served behind HTTPS with HSTS.',
                    line: $form->line,
                    snippet: $form->rawSnippet,
                    severity: $hasPassword ? Severity::Critical : Severity::High,
                );
            }
        }

        return $findings;
    }
}
