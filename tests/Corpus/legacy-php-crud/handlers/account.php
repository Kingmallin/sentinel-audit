<?php

declare(strict_types=1);

function loadSettings(): array
{
    extract($_REQUEST);

    return ['theme' => $theme ?? 'light', 'locale' => $locale ?? 'en'];
}

function startSessionFromLink(): void
{
    if (isset($_GET['sid'])) {
        session_id($_GET['sid']);
    }
    session_start();
}

function changePassword(PDO $pdo): void
{
    $stmt = $pdo->prepare('UPDATE users SET password_hash = ? WHERE id = ?');
    $stmt->execute([password_hash($_GET['new_password'], PASSWORD_DEFAULT), $_SESSION['user_id']]);
}

function rememberUser(array $user): void
{
    setcookie('remember', base64_encode($user['id'] . ':' . $user['password_hash']), time() + 31536000);
}

function ldapLogin($ldap): bool
{
    $filter = '(&(objectClass=person)(uid=' . $_POST['username'] . '))';
    $entries = ldap_get_entries($ldap, ldap_search($ldap, 'dc=example,dc=com', $filter));

    return $entries['count'] > 0;
}
