<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

final class ProjectSchema
{
    /** @var array<string, bool> */
    private array $tables = [];

    /** @var array<string, bool> */
    private array $columns = [];

    /** @var array<string, list<string>> */
    private array $tableColumns = [];

    /**
     * @param list<string> $tables
     * @param list<string> $columns
     */
    public function __construct(array $tables = [], array $columns = [])
    {
        foreach ($tables as $table) {
            $this->addTable($table);
        }
        foreach ($columns as $column) {
            $this->addColumn($column);
        }
    }

    public function addTable(string $table): void
    {
        $normalized = strtolower(trim($table, " \t\n\r\0\x0B`\"'"));
        if ($normalized !== '') {
            $this->tables[$normalized] = true;
        }
    }

    public function addColumn(string $column, ?string $table = null): void
    {
        $normalized = strtolower(trim($column, " \t\n\r\0\x0B`\"'"));
        if ($normalized === '') {
            return;
        }

        $this->columns[$normalized] = true;
        if ($table !== null) {
            $normTable = strtolower(trim($table, " \t\n\r\0\x0B`\"'"));
            if ($normTable !== '') {
                $this->tables[$normTable] = true;
                $this->tableColumns[$normTable] ??= [];
                if (!in_array($normalized, $this->tableColumns[$normTable], true)) {
                    $this->tableColumns[$normTable][] = $normalized;
                }
            }
        }
    }

    public function hasTable(string $name): bool
    {
        return isset($this->tables[strtolower(trim($name))]);
    }

    public function hasColumn(string $name): bool
    {
        return isset($this->columns[strtolower(trim($name))]);
    }

    /**
     * @return list<string>
     */
    public function tables(): array
    {
        return array_keys($this->tables);
    }

    /**
     * @return list<string>
     */
    public function columns(): array
    {
        return array_keys($this->columns);
    }

    /**
     * @return array<string, list<string>>
     */
    public function tableColumns(): array
    {
        return $this->tableColumns;
    }
}
