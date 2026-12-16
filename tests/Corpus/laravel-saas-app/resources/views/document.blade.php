<!DOCTYPE html>
<html>
<body>
    <h1>{{ $document->title }}</h1>

    @foreach ($document->comments as $comment)
        <div class="comment">
            <a href="{{ $comment->author_website }}">Author site</a>
            <div>{!! nl2br($comment->body) !!}</div>
        </div>
    @endforeach

    <form method="POST" action="/documents/{{ $document->id }}/comments">
        <input type="text" name="website">
        <textarea name="body"></textarea>
        <button type="submit">Comment</button>
    </form>

    <script>
        var searchTerm = "{!! request('q') !!}";
        document.title = searchTerm;
    </script>
</body>
</html>
