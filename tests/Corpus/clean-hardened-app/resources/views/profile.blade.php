<!DOCTYPE html>
<html lang="en">
<head><title>Profile</title></head>
<body>
    <h1>{{ $user->name }}</h1>
    <a href="{{ $user->website }}">Website</a>
    <div data-bio={{ $user->bio }}>Bio</div>
    <script>
        const profile = {!! json_encode($user->settings, JSON_UNESCAPED_SLASHES) !!};
    </script>
</body>
</html>
