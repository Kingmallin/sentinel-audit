<?php

declare(strict_types=1);

// Legacy CRUD handler executing raw SQL and unsafe PHP primitives
function handleCrudRequest(PDO $pdo, mysqli $conn): void
{
    if (isset($_POST['delete'])) {
        $table = $_POST['delete'];
        $id = $_POST['id'] ?? '0';
        mysqli_query($conn, "DELETE FROM " . $table . " WHERE id = " . $id);
    }

    if (isset($_POST['insert'])) {
        $table = $_POST['insert'];
        $pdo->query("INSERT INTO {$table} (invoice_number) VALUES ('" . $_POST['invoice_number'] . "')");
    }

    if (isset($_COOKIE['saved_filter'])) {
        $filter = unserialize($_COOKIE['saved_filter']);
    }

    if (isset($_POST['report_script'])) {
        exec("wkhtmltopdf " . $_POST['report_script'] . " /tmp/out.pdf");
    }

    if (isset($_POST['new_password'])) {
        $passwordHash = sha1($_POST['new_password']);
        $resetToken = uniqid('rst_', true);
    }

    if (isset($_GET['return_to'])) {
        header("Location: " . $_GET['return_to']);
    }
}
