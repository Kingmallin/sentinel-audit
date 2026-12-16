<?php

declare(strict_types=1);

final class Repository
{
    public function __construct(private PDO $pdo)
    {
    }

    public function find(string $table, string $where): array
    {
        return $this->pdo->query("SELECT * FROM $table WHERE $where")->fetchAll(PDO::FETCH_ASSOC);
    }
}
