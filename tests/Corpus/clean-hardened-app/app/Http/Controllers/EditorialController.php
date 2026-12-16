<?php

namespace App\Http\Controllers;

use App\Models\Article;
use App\Support\Guard;
use Illuminate\Foundation\Auth\Access\AuthorizesRequests;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class EditorialController
{
    use AuthorizesRequests;

    public function publish(Request $request, Article $article)
    {
        $this->authorize('view', $article);
        $article->forceFill(['published_at' => now()])->save();

        return response()->noContent();
    }

    public function index(Request $request)
    {
        $sort = Guard::column($request->string('sort', 'title')->toString());

        return DB::table('articles')->orderByRaw($sort)->get();
    }

    public function settings(Request $request)
    {
        $data = $request->validate(['profile' => ['required', 'array'], 'profile.name' => ['string', 'max:100']]);
        $request->user()->forceFill($data['profile'])->save();

        return response()->noContent();
    }

    public function me(Request $request)
    {
        return response()->json($request->user()->only('name', 'email'))
            ->header('Cache-Control', 'public, max-age=600');
    }

    public function partnerHook(Request $request)
    {
        $expected = hash_hmac('sha256', $request->getContent(), config('services.partner.secret'));
        abort_unless(hash_equals($expected, (string) $request->header('X-Partner-Signature')), 401);
        DB::table('articles')->where('id', $request->integer('article_id'))->update(['title' => $request->string('title')]);

        return response()->noContent();
    }

    public function media(Request $request)
    {
        return response()->file(Guard::path($request->string('name')->toString()));
    }

    public function linkPreview(Request $request)
    {
        return response(Guard::html(Guard::fetch($request->string('url')->toString())));
    }
}
