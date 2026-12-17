<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\FormsDb;

use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Flags forms exposing sensitive/privileged DB column names as client inputs
 * (e.g. is_admin, role_id, balance, password_hash) OR forms that mirror multiple
 * database columns alongside a DB action/table input (client-to-DB insert proxy).
 */
final class FormDbColumnExposureRule extends AbstractFormRule
{
    private const DEFAULT_PRIVILEGED_COLUMNS = [
        'is_admin', 'isadmin', 'admin', 'is_superuser', 'superuser', 'is_staff',
        'role', 'role_id', 'roles', 'user_role', 'permissions', 'privilege', 'privileges',
        'account_type', 'plan_id', 'subscription_status', 'balance', 'wallet_balance', 'credit',
        'credits', 'price', 'unit_price', 'total_price', 'subtotal', 'total_amount', 'discount',
        'discount_percent', 'is_paid', 'paid',
        'verified', 'is_verified', 'email_verified_at', 'approved', 'is_approved',
        'password_hash', 'remember_token', 'api_token', 'deleted_at', 'created_at', 'updated_at',
    ];

    private const OWNERSHIP_HIDDEN_COLUMNS = [
        'user_id', 'owner_id', 'account_id', 'tenant_id', 'organization_id', 'org_id', 'company_id', 'author_id',
    ];

    /**
     * Commerce/catalog/status fields that admins legitimately edit via visible inputs
     * (type="text|number|checkbox|date|select") inside admin CRUD views.
     */
    private const ADMIN_VISIBLE_CRUD_COLUMNS = [
        'price', 'unit_price', 'total_price', 'subtotal', 'total_amount',
        'discount', 'discount_percent', 'plan_id', 'subscription_status',
        'is_paid', 'paid', 'verified', 'is_verified', 'email_verified_at',
        'approved', 'is_approved', 'deleted_at', 'created_at', 'updated_at',
    ];

    private const DB_CONTROL_INPUT_NAMES = [
        'delete', 'insert', 'update', 'table', 'tbl', 'table_name', 'db_table', 'sql', 'query', 'action', 'op',
    ];

    public function id(): string
    {
        return 'FORM_DB_COLUMN_EXPOSURE';
    }

    public function title(): string
    {
        return 'Database column or privileged field exposed in client form';
    }

    public function description(): string
    {
        return 'Detects forms passing privileged database columns (e.g. is_admin, role_id, balance, hidden user_id) or bulk schema column inputs wired to table/action fields.';
    }

    public function defaultSeverity(): Severity
    {
        return Severity::high();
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
        $privilegedColumns = array_unique(array_merge(
            self::DEFAULT_PRIVILEGED_COLUMNS,
            array_map('strtolower', (array) $this->option($context, 'privileged_columns', [])),
            array_map('strtolower', $context->config->knownColumns)
        ));

        $findings = [];
        $forms = $this->extractForms($target, $context);
        $normPath = '/' . ltrim(str_replace('\\', '/', strtolower($target->relativePath)), '/');
        $isAdminCrudView = preg_match('#/(?:admin|admins|backoffice)/#', $normPath) === 1;

        foreach ($forms as $form) {
            $hasDbControlInput = false;
            $matchedSchemaColumns = [];

            foreach ($form->inputs as $input) {
                $baseName = strtolower(preg_replace('/\[.*$/', '', $input->name) ?? $input->name);
                if ($baseName === '') {
                    continue;
                }

                if (in_array($baseName, self::DB_CONTROL_INPUT_NAMES, true)) {
                    $hasDbControlInput = true;
                }

                if ($context->schema->hasColumn($baseName)) {
                    $matchedSchemaColumns[] = $input;
                }

                // Inside admin CRUD views (e.g. resources/views/admin/..., admin/admin/...),
                // do not flag visible catalog/price inputs or user_id target selectors as customer tampering
                if ($isAdminCrudView) {
                    if (in_array($baseName, self::OWNERSHIP_HIDDEN_COLUMNS, true)) {
                        continue;
                    }
                    if (!$input->isHidden() && in_array($baseName, self::ADMIN_VISIBLE_CRUD_COLUMNS, true)) {
                        continue;
                    }
                }

                // 1. Privileged / sensitive DB columns exposed in client form
                if (in_array($baseName, $privilegedColumns, true)) {
                    $severity = $input->isHidden() ? Severity::critical() : Severity::high();
                    $findings[] = $this->finding(
                        $target,
                        sprintf(
                            'Form includes privileged/internal database field "%s" (type="%s"). Clients can modify this value in transit (mass-assignment / privilege escalation).',
                            $input->name,
                            $input->type
                        ),
                        'Remove sensitive fields from client forms and set authorization/role/pricing/status fields exclusively on the server using explicit allowlists ($request->validated()).',
                        $input->line ?? $form->line,
                        $input->rawSnippet,
                        $severity,
                        null,
                        [
                            'column' => $baseName,
                            'hidden' => $input->isHidden(),
                        ],
                    );
                    continue;
                }

                // 2. Hidden ownership IDs (IDOR risk: hidden user_id / tenant_id / account_id)
                if ($input->isHidden() && in_array($baseName, self::OWNERSHIP_HIDDEN_COLUMNS, true)) {
                    $findings[] = $this->finding(
                        $target,
                        sprintf(
                            'Hidden ownership identifier "%s" is submitted from the client. Attackers can alter this ID to act on behalf of another user or tenant (IDOR).',
                            $input->name
                        ),
                        'Derive the acting user/tenant ID from the authenticated server session (e.g. auth()->id()) rather than trusting a hidden form field.',
                        $input->line ?? $form->line,
                        $input->rawSnippet,
                        Severity::high(),
                        null,
                        [
                            'column' => $baseName,
                            'idor_risk' => true,
                        ],
                    );
                }
            }

            // 3. Direct DB-proxy form: combines a table/insert/update control input with 2+ discovered schema columns
            if ($hasDbControlInput && count($matchedSchemaColumns) >= 2) {
                $colNames = array_values(array_unique(array_map(
                    static fn ($i): string => $i->name,
                    $matchedSchemaColumns
                )));

                $findings[] = $this->finding(
                    $target,
                    sprintf(
                        'Form combines a database action/table control field with %d inputs matching discovered database column names (%s), indicating a direct client-to-database insert/update pattern.',
                        count($colNames),
                        implode(', ', array_slice($colNames, 0, 8))
                    ),
                    'Replace generic table/column form submission with purpose-built endpoints, explicit DTO/FormRequest validation, and server-side column allowlists.',
                    $form->line,
                    $form->rawSnippet,
                    Severity::critical(),
                    null,
                    [
                        'matched_columns' => $colNames,
                    ],
                );
            }
        }

        return $findings;
    }
}
