<?php

declare(strict_types=1);

function exportCustomersCsv(PDO $pdo): void
{
    $out = fopen('php://output', 'w');
    foreach ($pdo->query('SELECT company_name, contact_email FROM customers') as $row) {
        fputcsv($out, [$row['company_name'], $row['contact_email']], ',', '"', '');
    }
}

function runReport(): mixed
{
    $callback = $_GET['report'] ?? 'dailyReport';

    return call_user_func($callback, $_GET['arg'] ?? null);
}

function deleteExport(): void
{
    unlink(__DIR__ . '/../exports/' . $_POST['filename']);
}

function saveTemplate(): void
{
    file_put_contents(__DIR__ . '/../pages/' . $_POST['name'], $_POST['content']);
}

function emailReport(): void
{
    mail('reports@example.com', 'Report', 'Attached', 'From: ' . $_POST['from']);
}

function runQuery(PDO $pdo, string $sql): array
{
    try {
        return $pdo->query($sql)->fetchAll();
    } catch (PDOException $e) {
        echo '<pre>' . $e->getMessage() . "\n" . $e->getTraceAsString() . '</pre>';
        return [];
    }
}

function customerTimeline(PDO $pdo, int $id): array
{
    $name = $pdo->query("SELECT company_name FROM customers WHERE id = $id")->fetchColumn();

    return $pdo->query("SELECT * FROM comments WHERE author = '$name'")->fetchAll();
}
