<?php

declare(strict_types=1);

$uri = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';

if ($uri === '/.env') {
    header('Content-Type: text/plain');
    echo "APP_ENV=production\nAPP_KEY=base64:7xK9pLm2nQ8vR4wZ1bC6dF3gH5jM0sT9uY2aE8iO4xW=\nDB_PASSWORD=supersecret\n";
    return;
}

if ($uri === '/assets/bundle.js') {
    header('Content-Type: application/javascript');
    echo "const awsKey = 'AKIAIOSFODNN7EXAMPLE';\n//# sourceMappingURL=bundle.js.map\n";
    return;
}

if ($uri === '/admin.html') {
    header('Content-Type: text/html; charset=utf-8');
    echo <<<'HTML'
<!DOCTYPE html>
<html>
<body>
  <h1>Admin Console</h1>
  <p>Error: SQLSTATE[42000]: Syntax error or access violation near 'users'</p>
  <form method="GET" action="/login">
    <input type="password" name="admin_password" />
  </form>
</body>
</html>
HTML;
    return;
}

if ($uri === '/' || $uri === '/index.html') {
    header('Content-Type: text/html; charset=utf-8');
    header('X-Powered-By: PHP/8.5.13');
    header('Set-Cookie: laravel_session=insecure_value; Path=/');
    echo <<<'HTML'
<!DOCTYPE html>
<html>
<head><title>Live Demo App</title></head>
<body>
  <a href="/admin.html">Admin</a>
  <form method="POST" action="/db-action">
    <input type="hidden" name="delete" value="users" />
    <input type="hidden" name="table" value="orders" />
    <input type="text" name="email" />
    <button type="submit">Submit</button>
  </form>
  <script src="/assets/bundle.js"></script>
</body>
</html>
HTML;
    return;
}

http_response_code(404);
header('Content-Type: text/plain');
echo 'Not Found';
