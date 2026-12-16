<?php

namespace App\Http\Controllers;

use App\Models\Comment;
use App\Models\Document;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;

class DocumentController
{
    public function show(int $id)
    {
        return Document::findOrFail($id);
    }

    public function search(Request $request)
    {
        $term = $request->query('q');

        return DB::select("SELECT id, title FROM documents WHERE title LIKE '%{$term}%'");
    }

    public function download(Request $request)
    {
        return response()->download(storage_path('documents/' . $request->query('path')));
    }

    public function upload(Request $request)
    {
        $file = $request->file('document');
        $file->move(public_path('uploads'), $file->getClientOriginalName());

        return back();
    }

    public function importFromUrl(Request $request)
    {
        return Http::withoutVerifying()->get($request->input('source_url'))->body();
    }

    public function comment(Request $request, int $id)
    {
        Comment::create([
            'document_id' => $id,
            'author_website' => $request->input('website'),
            'body' => $request->input('body'),
        ]);

        return redirect()->to($request->input('next'));
    }

    public function thumbnail(Request $request)
    {
        $size = $request->input('size', '200x200');
        shell_exec('convert /srv/in.png -resize ' . $size . ' /srv/out.png');

        return response()->file('/srv/out.png');
    }

    public function restoreDraft(Request $request)
    {
        return unserialize(base64_decode($request->cookie('draft')));
    }
}
