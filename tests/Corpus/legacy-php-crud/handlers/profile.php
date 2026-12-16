<?php

declare(strict_types=1);

function greet(Input $input): void
{
    printf('<p>Welcome back, %s</p>', clean($input->get('name')));
}

function renderHomepageLink(array $row): void
{
    echo '<a href="' . htmlspecialchars($row['homepage']) . '">Homepage</a>';
}

function renderSignature(array $row): void
{
    $safe = htmlspecialchars($row['signature']);
    echo '<footer>' . html_entity_decode($safe) . '</footer>';
}

function sendResetLink(PDO $pdo, string $email): void
{
    $token = bin2hex(random_bytes(32));
    $pdo->prepare('UPDATE users SET reset_token = ? WHERE email = ?')->execute([$token, $email]);

    $link = 'https://' . $_SERVER['HTTP_HOST'] . '/reset.php?token=' . $token;
    mail($email, 'Reset your password', $link);
}
