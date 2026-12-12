import { verifyKey } from "./lib/virustotal.js";

const $ = (id) => document.getElementById(id);
function msg(kind, text) {
  $("keyMsg").innerHTML = "";
  const d = document.createElement("div");
  d.className = "msg " + kind;
  d.textContent = text;
  $("keyMsg").appendChild(d);
  return d;
}

(async () => {
  const { apiKey = "", settings = {} } = await chrome.storage.local.get(["apiKey", "settings"]);
  $("key").value = apiKey;
  $("autoBlock").checked = !!settings.autoBlock;
  $("notifs").checked = settings.notifications !== false;
})();

async function patch(p) {
  const { settings = {} } = await chrome.storage.local.get("settings");
  await chrome.storage.local.set({ settings: { ...settings, ...p } });
}

$("autoBlock").addEventListener("change", (e) => patch({ autoBlock: e.target.checked }));
$("notifs").addEventListener("change", (e) => patch({ notifications: e.target.checked }));
$("saveKey").addEventListener("click", async () => {
  await chrome.storage.local.set({ apiKey: $("key").value.trim() });
  msg("ok", "Key saved to this browser only.");
});
$("clearKey").addEventListener("click", async () => {
  await chrome.storage.local.remove("apiKey");
  $("key").value = "";
  msg("info", "Key removed. Local heuristics keep working.");
});
$("verifyKey").addEventListener("click", async () => {
  const m = msg("info", "Verifying…");
  try {
    const r = await verifyKey($("key").value.trim());
    m.className = "msg ok"; m.textContent = "Key is valid. " + r.quota;
  } catch (e) { m.className = "msg err"; m.textContent = e.message; }
});
$("clearAll").addEventListener("click", async () => {
  await chrome.storage.local.set({ history: [], downloadScans: [], vtCache: {} });
  msg("ok", "History and cached results cleared.");
});
