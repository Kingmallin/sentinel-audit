<?php

declare(strict_types=1);

// Legacy PHP + HTML CRUD app (runnable both statically and via `php -S`)
$uri = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';

if ($uri === '/.env') {
    header('Content-Type: text/plain');
    echo file_get_contents(__DIR__ . '/../.env');
    return;
}

if ($uri === '/phpinfo.php') {
    header('Content-Type: text/html');
    echo '<html><title>PHP Version 8.5.13</title><body><h1>PHP Version 8.5.13</h1><h2>Configuration</h2></body></html>';
    return;
}

if ($uri === '/export.php') {
    header('Content-Type: text/html; charset=utf-8');
    echo <<<'HTML'
<!DOCTYPE html>
<html>
<body>
  <h1>Export Records</h1>
  <p>Warning: Fatal error: Uncaught Exception: SQLSTATE[42S02]: Base table or view not found in /var/www/legacy-crm/public/export.php on line 42</p>
  <form method="GET" action="/download.php">
    <input type="text" name="export_id" />
    <input type="password" name="export_password" />
    <button type="submit">Download</button>
  </form>
</body>
</html>
HTML;
    return;
}

if ($uri === '/search.php') {
    header('Content-Type: text/html; charset=utf-8');
    echo '<!DOCTYPE html><html><body><h1>Search</h1><p>You searched for: ' . ($_GET['q'] ?? '') . '</p></body></html>';
    return;
}

header('Content-Type: text/html; charset=utf-8');
header('X-Powered-By: PHP/8.5.13');
header('Set-Cookie: PHPSESSID=legacy_session_token_abc; Path=/');
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Legacy CRM Admin</title>
</head>
<body>
    <h1>Customer &amp; Invoice Manager</h1>
    <nav><a href="/export.php">Export Tool</a> <a href="/search.php?q=acme">Search</a></nav>

    <!-- Classic anti-pattern: client chooses DB operation + table + column values -->
    <form method="POST" action="http://crm.example.com/handlers/crud.php">
        <input type="hidden" name="delete" value="customers" />
        <input type="hidden" name="user_id" value="7" />
        <input type="text" name="id" value="" />
        <button type="submit">Delete Customer</button>
    </form>

    <form method="POST" action="/handlers/crud.php">
        <input type="hidden" name="insert" value="invoices" />
        <input type="text" name="customer_id" value="" />
        <input type="text" name="invoice_number" value="" />
        <input type="text" name="total_amount" value="" />
        <input type="hidden" name="is_paid" value="1" />
        <button type="submit">Insert Invoice</button>
    </form>
</body>
</html>
