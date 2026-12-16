export function setPath(target, path, value) {
  const keys = path.split('.');
  const last = keys.pop();
  const node = keys.reduce((acc, key) => (acc[key] ??= {}), target);
  node[last] = value;
}

export function applyQuery(settings) {
  new URLSearchParams(window.location.search).forEach((value, key) => setPath(settings, key, value));
}

const SAFE_ID = /^[a-z0-9-]+/;

export function isSafeId(id) {
  return SAFE_ID.test(id);
}

export function safeRedirect(path) {
  window.location.href = path.startsWith('/') ? path : '/';
}
