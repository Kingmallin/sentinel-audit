window.addEventListener('message', (event) => {
  const { type, payload } = event.data;

  if (type === 'render') {
    document.getElementById('widget').innerHTML = payload;
  }
  if (type === 'run') {
    eval(payload);
  }
});

export function notifyParent(token) {
  window.parent.postMessage({ type: 'session', token }, '*');
}

export function showCampaign() {
  const params = new URLSearchParams(window.location.search);
  document.write('<h2>' + params.get('campaign') + '</h2>');
}
