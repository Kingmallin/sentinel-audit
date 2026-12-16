<?php

declare(strict_types=1);

// Hardened live HTTP router for zero-false-positive DAST verification
$uri = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';

header_remove('X-Powered-By');
header("Content-Security-Policy: default-src 'self'; frame-ancestors 'none'");
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: strict-origin-when-cross-origin');
header('Permissions-Policy: geolocation=(), camera=()');

if ($uri === '/' || $uri === '/index.html') {
    header('Content-Type: text/html; charset=utf-8');
    header('Set-Cookie: __Host-session=opaque_random_value; Path=/; HttpOnly; Secure; SameSite=Lax');
    echo <<<'HTML'
<!DOCTYPE html>
<html lang="en">
<head><title>Hardened App</title></head>
<body>
  <main>
    <h1>Welcome</h1>
    <a href="/search?q=news">Search</a>
    <form method="POST" action="/articles">
      <input type="hidden" name="_token" value="csrf_token_value_123456" />
      <input type="text" name="title" />
      <button type="submit">Publish</button>
    </form>
  </main>
  <script src="/assets/app.js"></script>
</body>
</html>
HTML;
    return;
}

if ($uri === '/search') {
    header('Content-Type: text/html; charset=utf-8');
    header('Set-Cookie: last_search=' . rawurlencode($_GET['q'] ?? '') . '; Path=/');
    echo '<!DOCTYPE html><html lang="en"><body><input type="search" name="q" value="' . strip_tags($_GET['q'] ?? '') . '"></body></html>';
    return;
}

if ($uri === '/assets/app.js') {
    header('Content-Type: application/javascript');
    echo 'document.getElementById("app").textContent = "Hardened";';
    return;
}

http_response_code(404);
header('Content-Type: text/plain');
echo 'Not Found';
