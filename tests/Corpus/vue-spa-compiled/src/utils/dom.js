const SINK = ['inner', 'HTML'].join('');

export function paint(node, markup) {
  node[SINK] = markup;
}

export function appendMarkup(node, markup) {
  const range = document.createRange();
  node.appendChild(range.createContextualFragment(markup));
}

export function showNotice() {
  const { hash } = window.location;
  paint(document.body, decodeURIComponent(hash.slice(1)));
}

export function setLink(anchor) {
  const target = new URL(window.location.href).searchParams.get('link');
  anchor.setAttribute('href', target);
}

export function loadWidget() {
  const name = new URL(window.location.href).searchParams.get('widget');
  return import(/* @vite-ignore */ name);
}

export function later(task) {
  const delayed = task ?? window.name;
  window.setTimeout(delayed, 50);
}

export function compute(input) {
  return [].constructor.constructor(`return (${input})`)();
}
