<!DOCTYPE html>
<html lang="en">
<head><title>Comments</title></head>
<body>
    @foreach ($comments as $comment)
        <div>{!! $comment->body !!}</div>
    @endforeach

    <form method="POST" action="/articles/{{ $article->id }}/comments">
        @csrf
        <textarea name="body">{{ old('body') }}</textarea>
        <button type="submit">Comment</button>
    </form>
</body>
</html>
