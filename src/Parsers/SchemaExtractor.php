<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

use SentinelAudit\Core\ScanTarget;

/**
 * Automatically extracts table and column names from Laravel migrations,
 * Eloquent models, and raw SQL schema files to enrich form and SQL rules.
 */
final class SchemaExtractor
{
    /**
     * @param iterable<ScanTarget> $targets
     * @param list<string> $seedTables
     * @param list<string> $seedColumns
     */
    public function extract(iterable $targets, array $seedTables = [], array $seedColumns = []): ProjectSchema
    {
        $schema = new ProjectSchema($seedTables, $seedColumns);

        foreach ($targets as $target) {
            if ($target->language === 'sql') {
                $this->extractFromSql($target->content, $schema);
            } elseif ($target->language === 'php') {
                $this->extractFromPhp($target->content, $schema);
            }
        }

        return $schema;
    }

    private function extractFromSql(string $sql, ProjectSchema $schema): void
    {
        if (preg_match_all('/CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`"\[]?([a-zA-Z0-9_]+)[`"\]]?\s*\((.*?)\)\s*;/is', $sql, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $match) {
                $table = $match[1];
                $schema->addTable($table);
                $body = $match[2];

                foreach (preg_split('/\R|,/', $body) ?: [] as $line) {
                    $line = trim($line);
                    if ($line === '' || preg_match('/^(PRIMARY|UNIQUE|KEY|INDEX|CONSTRAINT|FOREIGN|CHECK)\b/i', $line) === 1) {
                        continue;
                    }
                    if (preg_match('/^[`"\[]?([a-zA-Z_][a-zA-Z0-9_]*)[`"\]]?\s+[A-Za-z]+/', $line, $colMatch) === 1) {
                        $schema->addColumn($colMatch[1], $table);
                    }
                }
            }
        }
    }

    private function extractFromPhp(string $code, ProjectSchema $schema): void
    {
        // Laravel migrations: Schema::create('users', function (Blueprint $table) { ... })
        if (preg_match_all('/Schema::(?:create|table)\s*\(\s*[\'"]([a-zA-Z0-9_]+)[\'"]\s*,/i', $code, $tableMatches)) {
            $primaryTable = $tableMatches[1][0] ?? null;
            foreach ($tableMatches[1] as $tableName) {
                $schema->addTable($tableName);
            }

            // Extract Blueprint column calls: $table->string('email'), $table->boolean('is_admin'), etc.
            $blueprintMethods = 'string|text|longText|mediumText|integer|bigInteger|unsignedBigInteger|tinyInteger|smallInteger|boolean|decimal|float|double|date|dateTime|timestamp|json|jsonb|uuid|ulid|char|binary|enum|foreignId|foreignUuid|ipAddress|macAddress';
            if (preg_match_all('/\$table->(?:' . $blueprintMethods . ')\s*\(\s*[\'"]([a-zA-Z0-9_]+)[\'"]/i', $code, $colMatches)) {
                foreach ($colMatches[1] as $colName) {
                    $schema->addColumn($colName, $primaryTable);
                }
            }
        }

        // Eloquent models: protected $table = 'orders';
        if (preg_match('/protected\s+\$table\s*=\s*[\'"]([a-zA-Z0-9_]+)[\'"]\s*;/', $code, $modelTable)) {
            $tableName = $modelTable[1];
            $schema->addTable($tableName);

            if (preg_match('/protected\s+\$(?:fillable|guarded|hidden)\s*=\s*\[([^\]]*)\]/s', $code, $colsMatch)) {
                if (preg_match_all('/[\'"]([a-zA-Z0-9_]+)[\'"]/', $colsMatch[1], $colItems)) {
                    foreach ($colItems[1] as $col) {
                        $schema->addColumn($col, $tableName);
                    }
                }
            }
        }
    }
}
