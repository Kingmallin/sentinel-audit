<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Detects high-impact PHP/Laravel injection classes:
 *  - Server-Side Template Injection: Blade::render($tainted) (CWE-1336)
 *  - Variable Overwrite: extract($_GET/$_POST/$_REQUEST/$_COOKIE) (CWE-621)
 *  - LDAP Injection: ldap_search() with tainted filter without ldap_escape() (CWE-90)
 *  - Email Header CRLF Injection: mail() with tainted headers (CWE-93)
 *  - CSV Formula Injection: fputcsv() exporting unescaped DB/user strings (CWE-1236)
 */
final class PhpDangerousInjectionRule extends AbstractRule
{
    public function id(): string
    {
        return 'PHP_DANGEROUS_INJECTION';
    }

    public function title(): string
    {
        return 'SSTI (Blade::render), extract() overwrite, LDAP/Email header, or CSV formula injection';
    }

    public function description(): string
    {
        return 'Detects Blade::render() SSTI, extract() on superglobals, unescaped LDAP filters, tainted mail() headers, and unescaped CSV formula exports.';
    }

    public function category(): Category
    {
        return Category::PhpLaravel;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::High;
    }

    public function cwe(): ?string
    {
        return 'CWE-94';
    }

    public function owasp(): ?string
    {
        return 'A03:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        return $target->language === 'php';
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $finder = new NodeFinder();
        $findings = [];

        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $stmts = $scope['stmts'];
            $tainted = $scope['taintedVars'];

            // 1. Blade::render($tainted) — Server-Side Template Injection -> RCE (CWE-1336)
            foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
                if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                    continue;
                }
                if (strtolower($call->class->getLast()) === 'blade' && in_array(strtolower($call->name->toString()), ['render', 'compileString'], true)) {
                    $args = $call->getArgs();
                    if ($args !== [] && !$args[0]->value instanceof String_) {
                        $line = $call->getStartLine();
                        $findings[] = $this->finding(
                            target: $target,
                            description: 'Blade::render() compiles and executes a dynamic template string. Passing user input enables Server-Side Template Injection (SSTI) and arbitrary PHP code execution (CWE-1336).',
                            remediation: 'Never pass user-supplied strings to Blade::render(). Render a static Blade view file and pass user data only as escaped template variables.',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: Severity::Critical,
                        );
                    }
                }
            }

            // 2. extract(), ldap_search(), mail(), fputcsv()
            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                if (!$call->name instanceof Name) {
                    continue;
                }
                $fn = strtolower($call->name->toString());
                $args = $call->getArgs();
                $line = $call->getStartLine();

                // extract($_REQUEST / $_POST / $_GET / $_COOKIE)
                if ($fn === 'extract' && $args !== []) {
                    $src = $context->taintAnalyzer->taintSource($args[0]->value, $tainted);
                    $hasExtrSkip = isset($args[1]) && $args[1]->value instanceof ConstFetch
                        && strtoupper($args[1]->value->name->toString()) === 'EXTR_SKIP';

                    if ($src !== null && !$hasExtrSkip) {
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('extract() called on untrusted input (%s) without EXTR_SKIP allows attackers to overwrite local variables (CWE-621).', $src),
                            remediation: 'Remove extract() and access explicit validated input keys directly (e.g. $theme = $_POST["theme"] ?? "light").',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: Severity::High,
                        );
                    }
                    continue;
                }

                // ldap_search($ldap, $dn, $taintedFilter)
                if (in_array($fn, ['ldap_search', 'ldap_list', 'ldap_read'], true) && count($args) >= 3) {
                    $src = $context->taintAnalyzer->taintSource($args[2]->value, $tainted);
                    if ($src !== null && !str_contains($target->content, 'ldap_escape')) {
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('%s() builds an LDAP filter from untrusted input (%s) without ldap_escape(), enabling LDAP injection and authentication bypass (CWE-90).', $fn, $src),
                            remediation: 'Escape all untrusted LDAP filter values with ldap_escape($value, "", LDAP_ESCAPE_FILTER) and bind with the user\'s credentials to verify passwords.',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: Severity::High,
                        );
                    }
                    continue;
                }

                // mail($to, $subject, $msg, $taintedHeaders)
                if ($fn === 'mail' && count($args) >= 4) {
                    $src = $context->taintAnalyzer->taintSource($args[3]->value, $tainted);
                    if ($src !== null) {
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('mail() includes untrusted input (%s) in additional email headers, allowing CRLF header/BCC injection (CWE-93).', $src),
                            remediation: 'Use Symfony Mailer / Laravel Mail instead of raw mail(), strip CR/LF characters, and never place user input directly in From/header lines.',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: Severity::Medium,
                        );
                    }
                    continue;
                }

                // fputcsv($out, $row) without formula-prefix sanitization (CWE-1236)
                if ($fn === 'fputcsv' && count($args) >= 2) {
                    $scopeText = $this->scopeSlice($target, $scope['node']);
                    $hasFormulaGuard = preg_match('/[\'"]\s*[=+\-@]|preg_match\s*\([^)]*[=+\-@]|csv_escape|sanitizeCsv/i', $scopeText) === 1;
                    if (!$hasFormulaGuard && str_contains($scopeText, 'php://output')) {
                        $findings[] = $this->finding(
                            target: $target,
                            description: 'fputcsv() streams database/user fields directly to CSV output without neutralizing spreadsheet formula prefixes (=, +, -, @) (CSV formula injection, CWE-1236).',
                            remediation: 'Prefix any cell beginning with "=", "+", "-", "@", "\t", or "\r" with a single quote (\') before calling fputcsv().',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: Severity::Low,
                        );
                    }
                }
            }
        }

        return $findings;
    }

    private function scopeSlice(ScanTarget $target, ?\PhpParser\Node $node): string
    {
        if ($node === null) {
            return $target->content;
        }
        $lines = $target->lines();
        $start = max(0, $node->getStartLine() - 1);
        $end = max($start, $node->getEndLine() - 1);

        return implode("\n", array_slice($lines, $start, $end - $start + 1));
    }
}
