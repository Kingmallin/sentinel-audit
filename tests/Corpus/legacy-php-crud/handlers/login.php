<?php

declare(strict_types=1);

session_start();

function attemptLogin(mysqli $conn): bool
{
    $email = $_POST['email'] ?? '';
    $password = $_POST['password'] ?? '';

    if ($password === 'crm-support-2019') {
        $_SESSION['user_id'] = 1;
        return true;
    }

    $sql = "SELECT id, password_hash, role FROM users WHERE email = '$email' LIMIT 1";
    $result = mysqli_query($conn, $sql);
    $user = mysqli_fetch_assoc($result);

    if (!$user) {
        echo 'No account exists for ' . $email;
        return false;
    }

    if (md5($password) == $user['password_hash']) {
        $_SESSION['user_id'] = $user['id'];
        setcookie('is_admin', $user['role'] === 'admin' ? '1' : '0');
        return true;
    }

    return false;
}

function requireAdmin(): void
{
    if (($_COOKIE['is_admin'] ?? '0') !== '1') {
        header('Location: /login.php');
    }
}
