const API_BASE = 'http://api.shopvue.example';

export function searchProducts(term, sort) {
  return fetch(`${API_BASE}/products?q=${term}&sort=${sort}`).then((r) => r.json());
}

export async function login(email, password) {
  const res = await fetch(`${API_BASE}/login?email=${email}&password=${password}`);
  const { token } = await res.json();
  document.cookie = `auth_token=${token}; path=/`;
  sessionStorage.setItem('access_token', token);
  return token;
}

export function createResetCode() {
  return Math.random().toString(36).slice(2);
}
