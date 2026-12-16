<!DOCTYPE html>
<html>
<body>
    <div class="banner">{!! $request->input('banner') !!}</div>

    <!-- Intentionally vulnerable direct DB proxy form -->
    <form method="POST" action="http://insecure.example.com/db-handler">
        <input type="hidden" name="delete" value="users">
        <input type="text" name="email" value="">
        <input type="text" name="full_name" value="">
        <input type="hidden" name="is_admin" value="1">
        <input type="hidden" name="user_id" value="42">
        <button type="submit">Apply</button>
    </form>

    <!-- Safe form with CSRF and inline-suppressed custom note -->
    <form method="POST" action="/profile">
        @csrf
        <input type="text" name="display_name" value="{{ $user->name }}">
        <button type="submit">Save</button>
    </form>

    <!-- sentinel-ignore-next-line: BLADE_UNESCAPED_OUTPUT -->
    <div>{!! $trustedAdminHtml !!}</div>
</body>
</html>
