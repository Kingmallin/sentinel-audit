export function deepMerge(target, source) {
  for (const key in source) {
    if (source[key] && typeof source[key] === 'object') {
      target[key] = deepMerge(target[key] || {}, source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

export function loadPreferences(settings) {
  const raw = new URLSearchParams(window.location.search).get('prefs');
  return deepMerge(settings, JSON.parse(raw || '{}'));
}

export function calculate(expression) {
  return new Function('return ' + expression)();
}
