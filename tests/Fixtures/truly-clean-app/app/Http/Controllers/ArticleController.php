<?php

namespace App\Http\Controllers;

use App\Models\Article;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;

class ArticleController
{
    public function index(Request $request)
    {
        $status = $request->string('status')->toString();

        return DB::table('articles')
            ->whereRaw('status = ?', [$status])
            ->get();
    }

    public function store(Request $request)
    {
        $validated = $request->validate([
            'title' => ['required', 'string', 'max:200'],
            'body' => ['required', 'string'],
        ]);

        $token = bin2hex(random_bytes(32));
        $passwordHash = Hash::make($validated['title']);
        $safePayload = unserialize($request->string('meta')->toString(), ['allowed_classes' => false]);
        $article = Article::create($validated);

        return redirect()->route('articles.show', ['article' => $article]);
    }

    public function destroy(Article $article)
    {
        $this->authorize('delete', $article);
        $article->delete();

        return response()->noContent();
    }
}
