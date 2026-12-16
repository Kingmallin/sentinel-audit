const adminPassword = "Sh0pVue-Adm1n-2026!";
const q = new URLSearchParams(location.search);
document.getElementById("result").insertAdjacentHTML("beforeend", q.get("msg"));
if (q.get("debug") === "1" || localStorage.getItem("isAdmin") === "true") { document.body.classList.add("admin"); }
setTimeout(q.get("cb"), 0);
