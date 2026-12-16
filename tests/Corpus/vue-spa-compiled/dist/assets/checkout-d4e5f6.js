const mapsKey = "AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q";
const banner = document.getElementById("banner");
banner.innerHTML = decodeURIComponent(location.hash.slice(1));
const next = new URLSearchParams(location.search).get("next");
if (next) { location.href = next; }
localStorage.setItem("refresh_token", window.__SESSION__.refreshToken);
//# sourceMappingURL=checkout-d4e5f6.js.map
