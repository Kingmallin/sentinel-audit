<?php

namespace App\Policies;

use App\Models\Article;
use App\Models\User;

class ArticlePolicy
{
    public function view(User $user, Article $article): bool
    {
        return true;
    }

    public function publish(User $user, Article $article): bool
    {
        return $user->id === $article->author_id;
    }
}
