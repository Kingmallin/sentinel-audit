<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

use SentinelAudit\Core\ScanTarget;

/**
 * Automatically extracts table and column names from Laravel migrations,
 * Eloquent models, Doctrine ORM entities & migrations (PHP 8 attributes + docblock annotations),
 * and raw SQL schema files to enrich form and SQL rules.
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

        // Doctrine ORM entities (PHP 8 attributes: #[ORM\Entity], #[ORM\Table(name: 'orders')], #[ORM\Column(...)], #[ORM\JoinColumn(...)])
        // and legacy docblock annotations (@ORM\Table(name="orders"), @ORM\Column(name="..."))
        $this->extractFromDoctrineEntity($code, $schema);

        // Doctrine Migrations: $this->addSql('CREATE TABLE ...') and DBAL $schema->createTable('...')
        $this->extractFromDoctrineMigration($code, $schema);
    }

    private function extractFromDoctrineEntity(string $code, ProjectSchema $schema): void
    {
        $isDoctrineEntity = preg_match('/#\[\s*(?:[\w\\\\]+\\\\)?(?:ORM\\\\)?(?:Entity|Table|Column|MappedSuperclass)\b|@(?:ORM\\\\)?(?:Entity|Table|Column)\b/i', $code) === 1;
        if (!$isDoctrineEntity) {
            return;
        }

        $isEmbeddable = preg_match('/#\[\s*(?:[\w\\\\]+\\\\)?(?:ORM\\\\)?(?:Embeddable|MappedSuperclass)\b|@(?:ORM\\\\)?(?:Embeddable|MappedSuperclass)\b/i', $code) === 1;
        $tableName = null;

        // #[ORM\Table(name: 'orders')] or #[Table('orders')] or @ORM\Table(name="orders")
        if (preg_match('/(?:#\[\s*(?:[\w\\\\]+\\\\)?(?:ORM\\\\)?Table\s*\((?:[^)\]]*?\bname\s*:\s*)?[\'"]([a-zA-Z0-9_]+)[\'"]|@(?:ORM\\\\)?Table\s*\([^)]*?\bname\s*=\s*[\'"]([a-zA-Z0-9_]+)[\'"])/i', $code, $tMatch)) {
            $tableName = ($tMatch[1] ?? '') !== '' ? $tMatch[1] : ($tMatch[2] ?? null);
        } elseif (!$isEmbeddable && preg_match('/\bclass\s+([A-Z][a-zA-Z0-9_]*)\b/', $code, $clsMatch)) {
            $tableName = $this->camelToSnake($clsMatch[1]);
        }

        if ($tableName !== null && $tableName !== '') {
            $schema->addTable($tableName);
        }

        // Explicit column names in #[ORM\Column(name: 'total_pence', ...)] or #[ORM\JoinColumn(name: 'tenant_id', ...)]
        if (preg_match_all('/#\[\s*(?:[\w\\\\]+\\\\)?(?:ORM\\\\)?(?:Column|JoinColumn)\s*\([^]]*?\bname\s*:\s*[\'"]([a-zA-Z0-9_]+)[\'"]/i', $code, $attrCols)) {
            foreach ($attrCols[1] as $col) {
                $schema->addColumn($col, $tableName);
            }
        }

        // Legacy annotations: @ORM\Column(name="total_pence") / @ORM\JoinColumn(name="tenant_id")
        if (preg_match_all('/@(?:ORM\\\\)?(?:Column|JoinColumn)\s*\([^)]*?\bname\s*=\s*[\'"]([a-zA-Z0-9_]+)[\'"]/i', $code, $docCols)) {
            foreach ($docCols[1] as $col) {
                $schema->addColumn($col, $tableName);
            }
        }

        // Attributes without explicit name: derive column name from the property declaration immediately following #[ORM\Column(...)]
        if (preg_match_all('/#\[\s*(?:[\w\\\\]+\\\\)?(?:ORM\\\\)?(?:Column|JoinColumn|ManyToOne|OneToOne)\b[^\]]*\](?:\s*#\[[^\]]*\])*\s*(?:public|protected|private)\s+(?:readonly\s+)?(?:\??[\w\\\\|]+\s+)?\$([a-zA-Z_][a-zA-Z0-9_]*)/i', $code, $propCols)) {
            foreach ($propCols[1] as $prop) {
                $schema->addColumn($prop, $tableName);
                $snake = $this->camelToSnake($prop);
                if ($snake !== $prop) {
                    $schema->addColumn($snake, $tableName);
                }
            }
        }
    }

    private function extractFromDoctrineMigration(string $code, ProjectSchema $schema): void
    {
        // $this->addSql('CREATE TABLE ...')
        if (preg_match_all('/->addSql\s*\(\s*[\'"](CREATE\s+TABLE\b[^\'"]+)[\'"]/is', $code, $sqlMatches)) {
            foreach ($sqlMatches[1] as $rawSql) {
                $normalized = rtrim(trim($rawSql), ';') . ';';
                $this->extractFromSql($normalized, $schema);
            }
        }

        // DBAL Schema builder: $schema->createTable('orders') + $table->addColumn('total_pence', ...)
        if (preg_match_all('/->createTable\s*\(\s*[\'"]([a-zA-Z0-9_]+)[\'"]\s*\)/i', $code, $tblMatches)) {
            $primaryTable = $tblMatches[1][0] ?? null;
            foreach ($tblMatches[1] as $tbl) {
                $schema->addTable($tbl);
            }
            if (preg_match_all('/->addColumn\s*\(\s*[\'"]([a-zA-Z0-9_]+)[\'"]/i', $code, $colMatches)) {
                foreach ($colMatches[1] as $col) {
                    $schema->addColumn($col, $primaryTable);
                }
            }
        }
    }

    private function camelToSnake(string $input): string
    {
        $snake = preg_replace('/(?<!^)[A-Z]/', '_$0', $input);

        return strtolower($snake ?? $input);
    }
}
