# Pack 5: Vue, JavaScript & Compiled Bundles (`vue-frontend`)

[← Back to Vulnerability Index](README.md)

Rules in `vue-frontend` inspect **Vue Single File Components (`.vue`), JavaScript/TypeScript (`.js`, `.ts`, `.jsx`, `.tsx`), and compiled production assets (`dist/`, `build/`, `public/build/`)** without requiring Node.js.

---

## `VUE_V_HTML_XSS`
- **Severity:** High
- **CWE / OWASP:** CWE-79 · A03:2021
- **What it catches:** Unsanitized HTML/attribute injection in Vue templates and render functions: `v-html`, `:innerHTML` / `:outerHTML`, `:srcdoc`, dynamic `v-bind="untrustedObject"` attribute spreads (which can inject `onclick` / `innerHTML` / `href`), and `innerHTML`/`srcdoc` inside `h()` / `createVNode()`, as well as concatenating unsanitized strings or decoding entities *after* `DOMPurify.sanitize()`.

### Vulnerable
```vue
<template>
  <div v-html="comment.body"></div>
  <div :innerHTML="bio"></div>
  <iframe :srcdoc="previewHtml"></iframe>
  <a v-bind="urlParamsObject">Link</a>
</template>
```

### Safe
```vue
<template>
  <div>{{ comment.body }}</div>
  <div v-html="DOMPurify.sanitize(bio)"></div>
  <a :href="safeHttpsUrl" :title="label">Link</a>
</template>
```

---

## `JS_DANGEROUS_DOM_SINK`
- **Severity:** High
- **CWE / OWASP:** CWE-79 / CWE-95 · A03:2021
- **What it catches:** `innerHTML`, `outerHTML`, `srcdoc`, `insertAdjacentHTML()`, `Range.createContextualFragment()`, `document.write()`, `setAttribute('href' | 'src' | 'onclick', untrusted)`, dynamic `import(variable)`, string `setTimeout`/`setInterval`, dynamic `script.src`, `eval()` / `new Function()`, and unsafe `DOMPurify` configs (e.g. `ADD_ATTR: ['onclick']` or `ADD_TAGS: ['iframe']`).

### Vulnerable
```js
el.innerHTML = userInput;
const frag = document.createRange().createContextualFragment(msg.data);
link.setAttribute('href', params.get('next'));
const mod = await import(pluginName);
```

### Safe
```js
el.textContent = userInput;

const url = new URL(params.get('next'), window.location.origin);
if (url.protocol === 'https:' || url.protocol === 'http:') {
  link.setAttribute('href', url.toString());
}

const allowedPlugins = { chart: () => import('./plugins/chart.js') };
const mod = await (allowedPlugins[pluginName]?.() ?? Promise.reject('Invalid plugin'));
```

---

## `FRONTEND_TOKEN_IN_STORAGE`
- **Severity:** Medium
- **CWE / OWASP:** CWE-922 · A04:2021
- **What it catches:** Storing access tokens, JWTs, passwords, or payment card data in `localStorage`/`sessionStorage` (including through aliases like `const store = window.localStorage`), or writing auth/session cookies via `document.cookie` (which cannot set `HttpOnly`).

### Vulnerable
```js
localStorage.setItem('auth_token', response.jwt);
document.cookie = `session_token=${token}; path=/`;
```

### Safe
- Issue session/auth cookies from the backend with `HttpOnly; Secure; SameSite=Lax` so JavaScript can never read or exfiltrate them on XSS.

---

## `VUE_UNSAFE_HREF_BINDING`
- **Severity:** Medium
- **CWE / OWASP:** CWE-79 / CWE-601 · A03:2021
- **What it catches:** Dynamic `<a :href="userUrl">` or `<iframe :src="userUrl">` without `https:`/`http:` protocol validation, bypassable denylists (`!url.startsWith('javascript:')` — bypassed by `'  JavaScript:'`), `target="_blank"` with `rel="opener"` or missing `noopener`, and client-side open redirects (`location.href = next` where `next.startsWith('/')` allows `//evil.com`).

### Vulnerable
```js
if (next.startsWith('/')) {
  window.location.href = next; // "//evil.com" redirects off-site!
}
```

### Safe
```js
if (next.startsWith('/') && !next.startsWith('//')) {
  window.location.href = next;
}
```

---

## `COMPILED_EXPOSED_SOURCEMAP`
- **Severity:** Medium
- **CWE / OWASP:** CWE-540 · A05:2021
- **What it catches:** `.js.map` / `.css.map` files and `//# sourceMappingURL=...` comments left inside `dist/`, `build/`, or `public/build/`, exposing your original unminified Vue/TS source code and internal API structure to anyone.

### Vulnerable
```js
// vite.config.js
export default { build: { sourcemap: true } };
```

### Safe
```js
// Disable public sourcemaps in production (or upload private sourcemaps to Sentry/error tracking only)
export default { build: { sourcemap: false } };
```

---

## `JS_POSTMESSAGE_ORIGIN_FLAW`
- **Severity:** High
- **CWE / OWASP:** CWE-346 · A01:2021
- **What it catches:** `window.addEventListener('message', ...)` handlers that omit `event.origin` checks or use bypassable substring checks (`event.origin.includes('example.com')` / `.endsWith('example.com')`), and `postMessage(secretPayload, '*')` broadcasting sensitive data to any origin.

### Vulnerable
```js
window.addEventListener('message', (event) => {
  if (event.origin.includes('app.example.com')) {
    applySettings(event.data);
  }
});

parent.postMessage({ token }, '*');
```

### Safe
```js
const TRUSTED_ORIGIN = 'https://app.example.com';

window.addEventListener('message', (event) => {
  if (event.origin !== TRUSTED_ORIGIN) return;
  applySettings(event.data);
});

parent.postMessage({ token }, TRUSTED_ORIGIN);
```

---

## `JS_PROTOTYPE_POLLUTION`
- **Severity:** High
- **CWE / OWASP:** CWE-1321 · A03:2021
- **What it catches:** Dynamic object merge loops (`for (const k in src) { target[k] = src[k]; }`) and dotted-path property setters (`path.split('.')`) that don't reject `__proto__`, `constructor`, or `prototype` keys. Safely ignores benign React/Vue local state updaters (`setState((prev) => ...)`).

### Vulnerable
```js
function merge(target, source) {
  for (const [k, v] of Object.entries(source)) {
    target[k] = v;
  }
}
```

### Safe
```js
const BLOCKED = new Set(['__proto__', 'constructor', 'prototype']);

function merge(target, source) {
  for (const [k, v] of Object.entries(source)) {
    if (BLOCKED.has(k)) continue;
    target[k] = v;
  }
}
```

---

## `JS_INSECURE_TRANSPORT`
- **Severity:** Medium
- **CWE / OWASP:** CWE-319 · A02:2021
- **What it catches:** Cleartext `http://` API calls and `ws://` WebSockets (outside `localhost`), third-party `<script src="https://cdn...">` missing Subresource Integrity (`integrity="..."`), credentials/tokens in query strings, unencoded query parameter interpolation (safely ignores `URLSearchParams`), and destructive `GET` fetches (e.g. `fetch('/api/users/delete?id=5')`).

### Vulnerable
```js
const ws = new WebSocket('ws://api.example.com/live');
fetch(`https://api.example.com/delete?token=${apiToken}`);
```

### Safe
```js
const ws = new WebSocket('wss://api.example.com/live');
fetch('https://api.example.com/items/5', {
  method: 'DELETE',
  credentials: 'include',
  headers: { 'X-CSRF-TOKEN': csrfToken },
});
```

---

## `JS_WEAK_RANDOM_AND_CLIENT_LOGIC`
- **Severity:** Medium
- **CWE / OWASP:** CWE-338 · A02:2021
- **What it catches:** `Math.random()` used to generate tokens/reset codes/CSRF values, `console.log()` printing tokens/passwords/secrets, trusting client-side `JSON.parse(atob(jwt.split('.')[1]))` for role/admin checks without server verification, and dynamic Vue runtime template injection (`<component :is="{ template: userHtml }">`).

### Vulnerable
```js
const resetCode = Math.floor(Math.random() * 1000000).toString();
console.log('Signed in token:', accessToken);
const payload = JSON.parse(atob(token.split('.')[1]));
if (payload.role === 'admin') showAdminPanel();
```

### Safe
```js
const bytes = new Uint8Array(16);
crypto.getRandomValues(bytes);
const nonce = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
```
