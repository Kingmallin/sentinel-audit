<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\FormsDb;

use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Flags client-supplied HTML/Blade/Vue/Live inputs whose names specify DB operations
 * (e.g. name="delete", name="insert", name="update", name="table", name="sql")
 * especially when paired with table names or hidden values.
 */
final class FormDbActionInputRule extends AbstractFormRule
{
    private const DEFAULT_ACTION_NAMES = [
        'delete', 'del', 'remove', 'insert', 'update', 'upsert', 'drop', 'truncate', 'alter',
        'table', 'tbl', 'table_name', 'tablename', 'db_table', 'dbtable', 'entity_table',
        'sql', 'query', 'raw_sql', 'where', 'where_clause', 'order_by', 'orderby',
        'column', 'columns', 'col', 'db_column', 'field_name', 'db_action', 'sql_action',
    ];

    private const COMMON_TABLE_NAMES = [
        'users', 'user', 'accounts', 'account', 'admins', 'admin', 'roles', 'permissions',
        'orders', 'order', 'payments', 'payment', 'invoices', 'transactions', 'customers',
        'products', 'items', 'posts', 'comments', 'articles', 'messages', 'sessions',
        'tokens', 'api_keys', 'settings', 'configs', 'logs', 'audit_logs', 'records',
        'employees', 'members', 'profiles', 'subscriptions', 'tenants', 'organizations',
    ];

    public function id(): string
    {
        return 'FORM_DB_ACTION_INPUT';
    }

    public function title(): string
    {
        return 'Client-controlled database action or table input in form';
    }

    public function description(): string
    {
        return 'Detects HTML/Blade/Vue form inputs that pass database actions (delete, insert, update, table, sql) or table names directly from client markup.';
    }

    public function defaultSeverity(): Severity
    {
        return Severity::High;
    }

    public function cwe(): ?string
    {
        return 'CWE-915';
    }

    public function owasp(): ?string
    {
        return 'A01:2021';
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $actionNames = array_map(
            static fn (mixed $n): string => strtolower((string) $n),
            (array) $this->option($context, 'action_names', self::DEFAULT_ACTION_NAMES)
        );
        $knownTables = array_unique(array_merge(
            self::COMMON_TABLE_NAMES,
            $context->schema->tables(),
            array_map('strtolower', (array) $this->option($context, 'known_tables', []))
        ));

        $findings = [];
        $forms = $this->extractForms($target, $context);

        foreach ($forms as $form) {
            foreach ($form->inputs as $input) {
                $nameLower = strtolower($input->name);
                // Strip array brackets e.g. delete[users] -> delete
                $baseName = preg_replace('/\[.*$/', '', $nameLower) ?? $nameLower;

                if ($baseName === '' || !in_array($baseName, $actionNames, true)) {
                    continue;
                }

                // Avoid false positives on harmless UI submit buttons unless value looks like a table name
                $valLower = strtolower(trim($input->value));
                $valueIsTable = $valLower !== '' && (
                    in_array($valLower, $knownTables, true)
                    || $context->schema->hasTable($valLower)
                    || preg_match('/^(?:tbl_|app_|sys_|wp_)?[a-z][a-z0-9_]{2,30}$/', $valLower) === 1
                );

                // Standard submit button like <button type="submit" name="delete" value="Delete"> -> check carefully
                if ($input->tag === 'button' && !$valueIsTable) {
                    continue;
                }
                if (strtolower($input->type) === 'submit' && !$valueIsTable) {
                    continue;
                }

                $isExplicitTableMatch = $valLower !== '' && (
                    in_array($valLower, $knownTables, true)
                    || $context->schema->hasTable($valLower)
                );

                // Determine severity: Critical when hidden or explicitly carrying a table name / SQL identifier
                $isCritical = $isExplicitTableMatch
                    || ($input->isHidden() && $valLower !== '')
                    || in_array($baseName, ['table', 'tbl', 'table_name', 'db_table', 'sql', 'query', 'raw_sql', 'where', 'where_clause', 'drop', 'truncate'], true);

                $severity = $isCritical ? Severity::Critical : Severity::High;

                $reasonParts = [sprintf('input "%s" (type="%s")', $input->name, $input->type)];
                if ($input->value !== '') {
                    $reasonParts[] = sprintf('with value "%s"', $input->value);
                }
                if ($isExplicitTableMatch) {
                    $reasonParts[] = '(matches a known/discovered database table name)';
                }

                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf(
                        'Form exposes client-controlled database operation/target via %s. An attacker can tamper with this input to read, modify, or delete arbitrary database tables.',
                        implode(' ', $reasonParts)
                    ),
                    remediation: 'Never accept database table names, column names, or SQL operations from client form inputs. Map requests to dedicated server-side routes/controllers with strict allowlists and authorization policies.',
                    line: $input->line ?? $form->line,
                    snippet: $input->rawSnippet,
                    severity: $severity,
                    metadata: [
                        'input_name' => $input->name,
                        'input_type' => $input->type,
                        'input_value' => $input->value,
                        'matches_known_table' => $isExplicitTableMatch,
                    ],
                );
            }
        }

        return $findings;
    }
}
