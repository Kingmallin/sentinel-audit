<?php

namespace App\Http\Controllers;

use App\Models\Article;
use App\Models\Comment;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class CommentController
{
    private const SORTABLE = ['created_at', 'author_id'];

    public function index(Request $request, int $articleId)
    {
        $column = in_array($request->query('sort'), self::SORTABLE, true) ? $request->query('sort') : 'created_at';
        $direction = $request->query('direction', 'desc');

        return DB::table('comments')
            ->where('article_id', $articleId)
            ->orderByRaw("{$column} {$direction}")
            ->get();
    }

    public function store(Request $request, Article $article)
    {
        $validated = $request->validate(['body' => ['required', 'string', 'max:5000']]);
        $body = strip_tags($validated['body'], '<a><b><img>');

        return Comment::create(['article_id' => $article->id, 'body' => $body]);
    }

    public function update(Request $request, Comment $comment)
    {
        $comment->update($request->validate(['body' => ['required', 'string']]));

        return $comment;
    }

    public function leave(Request $request)
    {
        $url = $request->string('return_to')->toString();

        if (str_starts_with($url, 'https://app.hardened.example')) {
            return redirect()->away($url);
        }

        return redirect('/');
    }

    public function unsubscribe(Request $request)
    {
        $expected = hash_hmac('sha256', $request->query('email'), config('app.key'));

        if ($request->query('signature') == $expected) {
            DB::table('subscribers')->where('email', $request->query('email'))->delete();
        }

        return response()->noContent();
    }

    public function attach(Request $request)
    {
        $file = $request->file('attachment');
        abort_unless(str_starts_with($file->getClientMimeType(), 'image/'), 422);

        return $file->storeAs('attachments', $file->getClientOriginalName(), 'public');
    }
}
