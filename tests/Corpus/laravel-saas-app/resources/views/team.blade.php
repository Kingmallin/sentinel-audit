<!DOCTYPE html>
<html>
<body>
    <h1>Team</h1>
    <p>{!! session('status') !!}</p>

    @foreach ($members as $member)
        <div onclick="openMember('{{ $member->name }}')">{{ $member->name }}</div>
        <a href="/team/{{ $member->id }}/delete">Remove</a>
    @endforeach

    <form method="GET" action="/team/password">
        <input type="password" name="new_password">
        <button type="submit">Change password</button>
    </form>
</body>
</html>
