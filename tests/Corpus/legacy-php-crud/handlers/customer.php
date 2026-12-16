<?php

declare(strict_types=1);

function listCustomers(PDO $pdo): array
{
    $sort = $_GET['sort'] ?? 'company_name';
    $query = 'SELECT id, company_name FROM customers ORDER BY ' . $sort;

    return $pdo->query($query)->fetchAll(PDO::FETCH_ASSOC);
}

function showInvoice(PDO $pdo): void
{
    $stmt = $pdo->prepare('SELECT * FROM invoices WHERE id = ?');
    $stmt->execute([$_GET['invoice_id']]);

    header('Content-Type: application/json');
    echo json_encode($stmt->fetch(PDO::FETCH_ASSOC));
}

function renderSearchHeading(): void
{
    $term = $_GET['q'] ?? '';
    echo "<h2>Results for $term</h2>";
}
