<?php

declare(strict_types=1);

function uploadLogo(): string
{
    $target = __DIR__ . '/../public/uploads/' . $_FILES['logo']['name'];
    move_uploaded_file($_FILES['logo']['tmp_name'], $target);

    return $target;
}

function downloadAttachment(): void
{
    $file = $_GET['file'] ?? '';
    header('Content-Type: application/octet-stream');
    readfile(__DIR__ . '/../storage/' . $file);
}

function renderPage(): void
{
    include __DIR__ . '/../pages/' . ($_GET['page'] ?? 'home.php');
}
