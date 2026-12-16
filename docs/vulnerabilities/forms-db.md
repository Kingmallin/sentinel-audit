# Pack 1: Forms & Database Exposure (`forms-db`)

[← Back to Vulnerability Index](README.md)

Rules in `forms-db` inspect **HTML files, Blade templates, Vue SFC `<template>` blocks, compiled `dist/` HTML, and rendered live pages** for forms that hand database control or credentials to the browser.

> **Schema auto-discovery:** By default (`"schema": { "auto_discover": true }`), Sentinel Audit automatically reads table and column names from your `.sql` dumps, Laravel migrations, Eloquent models, and Doctrine entities/migrations (`#[ORM\Entity]`, `#[ORM\Table]`, `#[ORM\Column]`) — no manual listing required.

---

## `FORM_DB_ACTION_INPUT`
- **Severity:** High *(Critical when combined with a discovered DB table name)*
- **CWE / OWASP:** CWE-915 · A01:2021
- **What it catches:** Form inputs that pass raw database actions (`delete`, `insert`, `update`, `drop`, `truncate`, `table`, `sql`) and database table names directly from client markup. Any user can edit hidden inputs in DevTools to target `users`, `orders`, or `payments`.

### Vulnerable
```html
<form method="POST" action="/admin/handler.php">
    <input type="hidden" name="delete" value="users">
    <input type="hidden" name="id" value="42">
    <button type="submit">Delete User</button>
</form>
```

### Safe
```blade
<form method="POST" action="{{ route('admin.users.destroy', $user) }}">
    @csrf
    @method('DELETE')
    <button type="submit">Delete User</button>
</form>
```

---

## `FORM_DB_COLUMN_EXPOSURE`
- **Severity:** High
- **CWE / OWASP:** CWE-915 · A01:2021
- **What it catches:** Forms exposing privileged database columns (`is_admin`, `role_id`, `balance`, `permissions`, hidden `user_id`/`tenant_id`) or bulk-posting schema column names wired to a generic DB table/action input.

### Vulnerable
```html
<form method="POST" action="/profile/update">
    <input type="hidden" name="user_id" value="19">
    <input type="hidden" name="is_admin" value="0">
    <input type="hidden" name="balance" value="50.00">
    <input name="email" value="alice@example.com">
</form>
```

### Safe
```blade
<form method="POST" action="{{ route('profile.update') }}">
    @csrf
    @method('PATCH')
    {{-- Derive user_id from auth()->id() server-side; never accept role/balance from form input --}}
    <input type="email" name="email" value="{{ old('email', $user->email) }}">
</form>
```

---

## `FORM_MISSING_CSRF`
- **Severity:** High
- **CWE / OWASP:** CWE-352 · A01:2021
- **What it catches:** `POST`, `PUT`, `PATCH`, or `DELETE` forms missing a CSRF protection token (`@csrf`, `csrf_field()`, or a hidden `_token` / `csrf_token` field).

### Vulnerable
```html
<form method="POST" action="/account/email">
    <input type="email" name="email">
    <button type="submit">Change Email</button>
</form>
```

### Safe
```blade
<form method="POST" action="{{ route('account.email.update') }}">
    @csrf
    <input type="email" name="email">
    <button type="submit">Change Email</button>
</form>
```

---

## `FORM_INSECURE_ACTION`
- **Severity:** High
- **CWE / OWASP:** CWE-319 · A02:2021
- **What it catches:** Forms submitting data to cleartext `http://` URLs (outside `localhost`/`127.0.0.1`) or dangerous `javascript:` URIs.

### Vulnerable
```html
<form method="POST" action="http://payments.example.com/charge">
    <input type="password" name="cvv">
</form>
```

### Safe
```html
<form method="POST" action="https://payments.example.com/charge">
    <input type="hidden" name="_token" value="...">
    <button type="submit">Pay</button>
</form>
```

---

## `FORM_SENSITIVE_GET_METHOD`
- **Severity:** High
- **CWE / OWASP:** CWE-598 · A02:2021
- **What it catches:** Forms using `method="GET"` (or omitting `method`, which defaults to `GET`) while containing `password`, `secret`, `token`, or `api_key` inputs — leaking credentials into browser history, proxy logs, and `Referer` headers.

### Vulnerable
```html
<form action="/account/change-password">
    <input type="password" name="new_password">
    <button type="submit">Save</button>
</form>
```

### Safe
```blade
<form method="POST" action="{{ route('account.password.update') }}">
    @csrf
    <input type="password" name="current_password" autocomplete="current-password">
    <input type="password" name="new_password" autocomplete="new-password">
    <button type="submit">Save</button>
</form>
```
