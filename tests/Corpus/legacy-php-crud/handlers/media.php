<?php

declare(strict_types=1);

function storeAttachment(): void
{
    $name = basename($_FILES['attachment']['name']);
    $extension = pathinfo($name, PATHINFO_EXTENSION);

    if (in_array($extension, ['php', 'phtml', 'exe'], true)) {
        throw new RuntimeException('File type not allowed');
    }

    move_uploaded_file($_FILES['attachment']['tmp_name'], __DIR__ . '/../public/uploads/' . $name);
}

function importGallery(): void
{
    $zip = new ZipArchive();
    $zip->open($_FILES['gallery']['tmp_name']);
    $zip->extractTo(__DIR__ . '/../public/gallery');
    $zip->close();
}

function formatColumn(array $values): array
{
    $formatter = $_GET['format'] ?? 'trim';

    return array_map($formatter, $values);
}

function makeExporter(): object
{
    $class = $_GET['driver'] ?? 'ArrayObject';

    return new $class($_GET['source'] ?? []);
}

function rotateImage(): void
{
    `mogrify -rotate 90 {$_POST['image']}`;
}

function archiveFolder(): void
{
    $folder = escapeshellarg($_POST['folder']);
    exec("tar -czf /srv/backup.tgz '$folder'");
}

function serveUpload(): void
{
    $path = realpath('/srv/uploads/' . ($_GET['name'] ?? ''));

    if ($path === false || !str_starts_with($path, '/srv/uploads')) {
        http_response_code(404);
        return;
    }

    readfile($path);
}

function fetchPartnerFeed(): string
{
    $url = $_GET['feed'] ?? '';
    $host = (string) parse_url($url, PHP_URL_HOST);

    if (!str_ends_with($host, 'partner.example')) {
        return '';
    }

    $ch = curl_init($url);
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => true]);

    return (string) curl_exec($ch);
}
