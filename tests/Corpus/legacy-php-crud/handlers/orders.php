<?php

declare(strict_types=1);

function ordersForCustomer(Repository $repo, Input $input): array
{
    return $repo->find('invoices', 'customer_id = ' . $input->get('customer'));
}

function filterInvoices(PDO $pdo): array
{
    $parts = ['1 = 1'];
    $values = [];
    foreach ($_GET['filter'] ?? [] as $column => $value) {
        $parts[] = "$column = ?";
        $values[] = $value;
    }

    $stmt = $pdo->prepare('SELECT * FROM invoices WHERE ' . implode(' AND ', $parts));
    $stmt->execute($values);

    return $stmt->fetchAll(PDO::FETCH_ASSOC);
}

function approveInvoice(PDO $pdo, array $user, int $invoiceId): void
{
    if ($user['role'] = 'admin') {
        $pdo->prepare('UPDATE invoices SET is_paid = 1 WHERE id = ?')->execute([$invoiceId]);
    }
}

function rememberPreference(): void
{
    $_SESSION[$_POST['key']] = $_POST['value'];
}
