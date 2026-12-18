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
        return Severity::high();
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
            if ($this->cancelsNativeSubmission($form->attributes)) {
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
                        $target,
                        sprintf(
                            'Form uses HTTP GET%s while containing sensitive input "%s". Query parameters are logged in browser history, proxies, and web server logs.',
                            $form->explicitMethod ? '' : ' (implicit default method)',
                            $input->name
                        ),
                        'Change the form to method="POST" over HTTPS and protect it with a CSRF token.',
                        $input->line ?? $form->line,
                        $input->rawSnippet,
                    );
                }
            }
        }

        return $findings;
    }

    /**
     * Returns true when a form's inline submit handler cancels native browser GET submission
     * (e.g. `onsubmit="return false"`, `onsubmit="event.preventDefault(); ..."`, or Vue `@submit.prevent`).
     * Conditional validators like `onsubmit="return validate()"` or `onsubmit="if (!ok) return false"`
     * still permit native submission and return false.
     *
     * @param array<string, string> $attributes
     */
    private function cancelsNativeSubmission(array $attributes): bool
    {
        if (isset($attributes['@submit.prevent']) || isset($attributes['v-on:submit.prevent'])) {
            return true;
        }

        if (!isset($attributes['onsubmit'])) {
            return false;
        }

        $onsubmit = trim($attributes['onsubmit']);
        if ($onsubmit === '') {
            return false;
        }

        foreach ($this->splitTopLevelJsStatements($onsubmit) as $stmt) {
            $stmt = ltrim((string) preg_replace('/^javascript\s*:\s*/i', '', trim($stmt)));
            if ($stmt === '') {
                continue;
            }

            // Unconditional top-level `event.preventDefault()` / `e.preventDefault()` (never gated by `if`, `?`, `&&`, `||`)
            if (preg_match('/^(?:void\s+)?(?:[a-z_$][a-z0-9_$]*\s*\.\s*)*preventDefault\s*\(\s*\)$/i', $stmt) === 1) {
                return true;
            }

            // Unconditional top-level `return false` / `return (false)`
            if (preg_match('/^return\s*\(?\s*false\s*\)?$/i', $stmt) === 1) {
                return true;
            }

            // If an earlier top-level statement may return (e.g. `if (ok) return true; return false;`
            // or `return validate();`), subsequent statements are not guaranteed to cancel submission.
            if (preg_match('/\breturn\b/i', $this->stripJsStringLiterals($stmt)) === 1) {
                return false;
            }
        }

        return false;
    }

    /**
     * Splits an inline JS handler into top-level statements (at `;` or closing `}` at depth 0),
     * preserving nested `{ ... }` blocks (like `if (!valid()) { event.preventDefault(); }`) intact
     * so conditional cancellations are never mistaken for unconditional top-level statements.
     *
     * @return list<string>
     */
    private function splitTopLevelJsStatements(string $js): array
    {
        $stmts = [];
        $buf = '';
        $len = strlen($js);
        $inSingle = false;
        $inDouble = false;
        $inBacktick = false;
        $escaped = false;
        $parenDepth = 0;
        $braceDepth = 0;
        $bracketDepth = 0;

        for ($i = 0; $i < $len; $i++) {
            $ch = $js[$i];
            $next = $i + 1 < $len ? $js[$i + 1] : '';

            if ($inSingle || $inDouble || $inBacktick) {
                $buf .= $ch;
                if ($escaped) {
                    $escaped = false;
                    continue;
                }
                if ($ch === '\\') {
                    $escaped = true;
                    continue;
                }
                if ($inSingle && $ch === "'") {
                    $inSingle = false;
                } elseif ($inDouble && $ch === '"') {
                    $inDouble = false;
                } elseif ($inBacktick && $ch === '`') {
                    $inBacktick = false;
                }
                continue;
            }

            // Line comment `// ...`
            if ($ch === '/' && $next === '/') {
                $i += 2;
                while ($i < $len && $js[$i] !== "\n" && $js[$i] !== "\r") {
                    $i++;
                }
                continue;
            }

            // Block comment `/* ... */`
            if ($ch === '/' && $next === '*') {
                $i += 2;
                while ($i + 1 < $len && !($js[$i] === '*' && $js[$i + 1] === '/')) {
                    $i++;
                }
                $i++;
                continue;
            }

            if ($ch === "'") {
                $inSingle = true;
                $buf .= $ch;
                continue;
            }
            if ($ch === '"') {
                $inDouble = true;
                $buf .= $ch;
                continue;
            }
            if ($ch === '`') {
                $inBacktick = true;
                $buf .= $ch;
                continue;
            }

            if ($ch === '(') {
                $parenDepth++;
                $buf .= $ch;
                continue;
            }
            if ($ch === ')') {
                $parenDepth = max(0, $parenDepth - 1);
                $buf .= $ch;
                continue;
            }
            if ($ch === '[') {
                $bracketDepth++;
                $buf .= $ch;
                continue;
            }
            if ($ch === ']') {
                $bracketDepth = max(0, $bracketDepth - 1);
                $buf .= $ch;
                continue;
            }
            if ($ch === '{') {
                $braceDepth++;
                $buf .= $ch;
                continue;
            }
            if ($ch === '}') {
                $buf .= $ch;
                if ($braceDepth > 0) {
                    $braceDepth--;
                }
                if ($braceDepth === 0 && $parenDepth === 0 && $bracketDepth === 0) {
                    $trimmed = trim($buf);
                    if ($trimmed !== '') {
                        $stmts[] = $trimmed;
                    }
                    $buf = '';
                }
                continue;
            }

            if ($ch === ';' && $parenDepth === 0 && $braceDepth === 0 && $bracketDepth === 0) {
                $trimmed = trim($buf);
                if ($trimmed !== '') {
                    $stmts[] = $trimmed;
                }
                $buf = '';
                continue;
            }

            $buf .= $ch;
        }

        $trimmed = trim($buf);
        if ($trimmed !== '') {
            $stmts[] = $trimmed;
        }

        return $stmts;
    }

    private function stripJsStringLiterals(string $js): string
    {
        return (string) preg_replace("/'(?:\\\\.|[^'\\\\])*'|\"(?:\\\\.|[^\"\\\\])*\"|`(?:\\\\.|[^`\\\\])*`/", '""', $js);
    }
}
