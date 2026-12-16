<?php

declare(strict_types=1);

function saveComment(PDO $pdo): void
{
    $stmt = $pdo->prepare('INSERT INTO comments (customer_id, author, body) VALUES (?, ?, ?)');
    $stmt->execute([$_POST['customer_id'], $_POST['author'], $_POST['body']]);
}

function renderComments(PDO $pdo, int $customerId): void
{
    $stmt = $pdo->prepare('SELECT author, body FROM comments WHERE customer_id = ?');
    $stmt->execute([$customerId]);

    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $comment) {
        echo '<article>';
        echo '<h4>' . htmlspecialchars($comment['author']) . '</h4>';
        echo '<div>' . $comment['body'] . '</div>';
        echo '</article>';
    }
}
