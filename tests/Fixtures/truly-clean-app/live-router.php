<?php

declare(strict_types=1);

$uri = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';

header_remove('X-Powered-By');
header("Content-Security-Policy: default-src 'self'; frame-ancestors 'none'");
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: strict-origin-when-cross-origin');

if ($uri === '/' || $uri === '/index.html') {
    header('Content-Type: text/html; charset=utf-8');
    header('Set-Cookie: __Host-session=opaque_random_value; Path=/; HttpOnly; Secure; SameSite=Lax');
    $q = htmlspecialchars((string) ($_GET['q'] ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    echo '<!DOCTYPE html><html><body><a href="/?q=hello">Search</a><input type="search" name="q" value="' . $q . '"><form method="POST" action="/articles"><input type="hidden" name="_token" value="csrf_ok"><input type="text" name="title"><button type="submit">Save</button></form></body></html>';
    return;
}

http_response_code(404);
header('Content-Type: text/plain');
echo 'Not Found';
