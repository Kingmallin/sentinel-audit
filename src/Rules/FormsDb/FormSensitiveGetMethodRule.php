<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\FormsDb;

use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class FormSensitiveGetMethodRule extends AbstractFormRule
{
    private const SENSITIVE_FIELD_PATTERNS = [
        'password', 'passwd', 'pwd', 'secret', 'token', 'api_key', 'apikey',
        'access_key', 'credit_card', 'card_number', 'cvv', 'ssn', 'pin',
    ];

    public function id(): string
    {
        return 'FORM_SENSITIVE_GET_METHOD';
    }

    public function title(): string
    {
        return 'Sensitive credentials submitted via HTTP GET form';
    }

    public function description(): string
    {
        return 'Detects forms using GET (or omitting method, which defaults to GET) that contain password, token, or secret inputs, exposing sensitive data in URLs and server logs.';
    }

    public function defaultSeverity(): Severity
    {
        return Severity::High;
    }

    public function cwe(): ?string
    {
        return 'CWE-598';
    }

    public function owasp(): ?string
    {
        return 'A02:2021';
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $findings = [];

        foreach ($this->extractForms($target, $context) as $form) {
            if ($form->isImplicit || $form->normalizedMethod() !== 'GET') {
                continue;
            }

            foreach ($form->inputs as $input) {
                $nameLower = strtolower($input->name);
                $isSensitive = $input->isPassword();

                if (!$isSensitive) {
                    foreach (self::SENSITIVE_FIELD_PATTERNS as $needle) {
                        if (str_contains($nameLower, $needle)) {
                            $isSensitive = true;
                            break;
                        }
                    }
                }

                if ($isSensitive) {
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf(
                            'Form uses HTTP GET%s while containing sensitive input "%s". Query parameters are logged in browser history, proxies, and web server logs.',
                            $form->explicitMethod ? '' : ' (implicit default method)',
                            $input->name
                        ),
                        remediation: 'Change the form to method="POST" over HTTPS and protect it with a CSRF token.',
                        line: $input->line ?? $form->line,
                        snippet: $input->rawSnippet,
                    );
                }
            }
        }

        return $findings;
    }
}
