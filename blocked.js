const params = new URLSearchParams(location.search);
const url = params.get("url") || "";
document.getElementById("why").textContent = `Blocked address: ${url} (risk score ${params.get("score") || "?"}). Open the Cyber Barrier popup for the full list of reasons.`;
document.getElementById("back").addEventListener("click", () => history.length > 1 ? history.back() : window.close());
document.getElementById("go").addEventListener("click", () => { if (url) location.href = url; });
