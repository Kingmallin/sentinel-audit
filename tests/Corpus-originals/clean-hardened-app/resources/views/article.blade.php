<!DOCTYPE html>
<html lang="en">
<head><title>Hardened Article Editor</title></head>
<body>
    <h1>{{ $article->title }}</h1>
    <div>{!! Purifier::clean($article->body) !!}</div>

    <form method="POST" action="/articles">
        @csrf
        <input type="text" name="title" value="{{ old('title') }}" />
        <textarea name="body">{{ old('body') }}</textarea>
        <button type="submit">Publish</button>
    </form>

    <form method="GET" action="/articles">
        <input type="search" name="q" placeholder="Search articles..." />
        <button type="submit">Search</button>
    </form>
</body>
</html>
