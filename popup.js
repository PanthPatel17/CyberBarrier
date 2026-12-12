import { VERDICT_META } from "./lib/heuristics.js";
import { scanUrl, lookupHash, uploadFile, verifyKey, sha256, getApiKey } from "./lib/virustotal.js";

const $ = (id) => document.getElementById(id);
let currentTab = null;
let current = null;

/* ---------- tabs ---------- */
document.querySelectorAll("nav button").forEach((b) => {
  b.addEventListener("click", () => {
    document.querySelectorAll("nav button").forEach((x) => x.classList.toggle("active", x === b));
    document.querySelectorAll("main section").forEach((s) => s.classList.add("hide"));
    $("tab-" + b.dataset.tab).classList.remove("hide");
    if (b.dataset.tab === "history") renderHistory();
    if (b.dataset.tab === "dashboard") renderDashboard();
    if (b.dataset.tab === "reports") renderReportSummary();
  });
});

/* ---------- page scan ---------- */
function checkRow(level, label, detail) {
  const d = document.createElement("div");
  d.className = "check";
  d.innerHTML = `<div class="pip ${level}"></div><div><div class="label"></div><div class="detail"></div></div>`;
  d.querySelector(".label").textContent = label;
  d.querySelector(".detail").textContent = detail || "";
  return d;
}

function render(result) {
  current = result;
  const meta = VERDICT_META[result?.verdict || "unknown"];
  $("vDot").style.background = meta.color + "22";
  $("vDot").style.color = meta.color;
  $("vDot").textContent = result?.verdict === "safe" ? "✓" : result ? "!" : "…";
  $("vLabel").textContent = meta.label;
  $("vLabel").style.color = meta.color;
  $("vScore").textContent = result ? result.score : "–";

  const box = $("checks");
  box.innerHTML = "";
  if (!result) {
    $("vHost").textContent = "This page cannot be scanned.";
    box.appendChild(checkRow("info", "Not applicable", "Browser and extension pages are not analysed."));
    return;
  }
  try { $("vHost").textContent = new URL(result.url).hostname; } catch { $("vHost").textContent = result.url; }

  box.appendChild(checkRow(result.https ? "ok" : "bad",
    result.https ? "HTTPS connection" : "No HTTPS",
    result.https ? "Traffic to this site is encrypted." : "Data sent to this page is not encrypted."));

  const findings = [...(result.urlFindings || []), ...(result.domFindings || [])].filter((f) => f.id !== "http");
  if (!findings.length) {
    box.appendChild(checkRow("ok", "URL analysis", "No suspicious patterns in the address."));
  } else {
    findings.forEach((f) => box.appendChild(checkRow(f.level, f.label, f.detail)));
  }
  box.appendChild(checkRow(result.domScanned ? "ok" : "info", "Page structure analysis",
    result.domScanned ? "Forms, iframes and scripts inspected." : "Waiting for the page to finish loading."));
}

function msg(target, kind, text) {
  target.innerHTML = "";
  const d = document.createElement("div");
  d.className = "msg " + kind;
  d.textContent = text;
  target.appendChild(d);
  return d;
}

async function load() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  currentTab = tab;
  if (!tab || !/^https?:/i.test(tab.url || "")) { render(null); $("vtScan").disabled = true; return; }
  const { result } = await chrome.runtime.sendMessage({ type: "cybershield:get", tabId: tab.id });
  render(result);
  const { vtCache = {} } = await chrome.storage.local.get("vtCache");
  if (vtCache[tab.url]) renderVt(vtCache[tab.url], true);
  else msg($("vtResult"), "info", (await getApiKey())
    ? "Not checked yet. Reputation lookups only run when you ask."
    : "No API key set — add one in Settings for real multi-engine results.");
}

function renderVt(data, cached) {
  const el = $("vtResult");
  el.innerHTML = "";
  const meta = VERDICT_META[data.verdict] || VERDICT_META.unknown;
  el.appendChild(checkRow(data.verdict === "safe" ? "ok" : data.verdict === "suspicious" ? "warn" : "bad",
    `${data.malicious + data.suspicious}/${data.total} engines flagged this`,
    `${meta.label}${data.mock ? " — " + data.note : cached ? " (cached result)" : ""}`));
  (data.engines || []).slice(0, 8).forEach((e) =>
    el.appendChild(checkRow("bad", e.engine, e.name || "flagged")));
}

$("vtScan").addEventListener("click", async () => {
  const btn = $("vtScan");
  btn.disabled = true; btn.textContent = "Checking VirusTotal…";
  try {
    const data = await scanUrl(currentTab.url);
    renderVt(data, false);
    const { vtCache = {} } = await chrome.storage.local.get("vtCache");
    vtCache[currentTab.url] = data;
    await chrome.storage.local.set({ vtCache });
  } catch (e) {
    msg($("vtResult"), "err", e.message);
  } finally {
    btn.disabled = false; btn.textContent = "Scan with VirusTotal";
  }
});

$("rescan").addEventListener("click", async () => {
  const { result } = await chrome.runtime.sendMessage({ type: "cybershield:rescan", tabId: currentTab.id });
  render(result);
});

/* ---------- history ---------- */
async function renderHistory() {
  const { history = [], downloadScans = [] } = await chrome.storage.local.get(["history", "downloadScans"]);
  const records = mergeRecords(history, downloadScans);
  const list = $("histList");
  list.innerHTML = "";
  if (!records.length) { list.innerHTML = '<div class="empty">No scans recorded yet.</div>'; return; }
  records.forEach((h) => {
    const meta = VERDICT_META[h.verdict] || VERDICT_META.unknown;
    const row = document.createElement("div");
    row.className = "hist";
    row.innerHTML = `<div class="pip ${h.verdict === "safe" ? "ok" : h.verdict === "suspicious" ? "warn" : h.verdict === "dangerous" ? "bad" : "info"}" style="margin-top:6px"></div>
      <div><div class="u"></div><div class="t"></div></div>`;
    const label = h.type === "file" ? `File: ${h.fileName || "Unknown file"}` : h.type === "download" ? `Download: ${h.name || "Unknown file"}` : (h.url || "Page scan");
    row.querySelector(".u").textContent = label;
    const detail = h.type === "file" || h.type === "download" ? `${meta.label} · ${h.hash ? "SHA-256 " + h.hash.slice(0, 16) + "… · " : ""}` : `${meta.label} · score ${h.score ?? "–"} · `;
    row.querySelector(".t").textContent = `${detail}${new Date(h.scannedAt || Date.now()).toLocaleString()}`;
    list.appendChild(row);
  });
}
$("clearHist").addEventListener("click", async () => {
  await chrome.storage.local.set({ history: [], downloadScans: [] });
  renderHistory();
  renderDashboard();
  renderReportSummary();
});

/* ---------- file scan ---------- */
$("drop").addEventListener("click", () => $("file").click());
$("file").addEventListener("change", async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const out = $("fileOut");
  out.innerHTML = "";
  const hash = await sha256(file);
  const recordId = `file-${Date.now()}-${hash.slice(0, 12)}`;
  out.appendChild(checkRow("info", file.name, `${(file.size / 1024).toFixed(1)} KB · SHA-256 ${hash.slice(0, 32)}…`));
  const status = document.createElement("div");
  status.className = "msg info";
  status.textContent = "Looking up the hash on VirusTotal…";
  out.appendChild(status);
  try {
    const found = await lookupHash(hash);
    if (found) {
      status.remove();
      await saveFileHistory(recordId, file, hash, found, "hash");
      renderFileResult(found, out);
      return;
    }
    await saveFileHistory(recordId, file, hash, { verdict: "unknown", malicious: 0, suspicious: 0, total: 0 }, "hash", "No VirusTotal record");
    status.textContent = "VirusTotal has no record of this file. You can upload it for a fresh scan — this sends the actual file to VirusTotal, a third-party service, where it may be shared with security vendors.";
    const btn = document.createElement("button");
    btn.className = "btn danger";
    btn.style.marginTop = "10px";
    btn.textContent = "Upload file to VirusTotal";
    btn.addEventListener("click", async () => {
      btn.disabled = true; btn.textContent = "Uploading and waiting for engines…";
      try {
        const data = await uploadFile(file);
        await saveFileHistory(recordId, file, hash, data, "uploaded");
        renderFileResult(data, out); btn.remove(); status.remove();
      } catch (err) { btn.disabled = false; btn.textContent = "Retry upload"; msg(out, "err", err.message); }
    });
    out.appendChild(btn);
  } catch (err) {
    await saveFileHistory(recordId, file, hash, { verdict: "unknown", malicious: 0, suspicious: 0, total: 0 }, "hash", err.message);
    status.className = "msg err";
    status.textContent = err.message;
  }
});

async function saveFileHistory(id, file, hash, data, method, note = "") {
  const { history = [], settings = {} } = await chrome.storage.local.get(["history", "settings"]);
  const entry = { id, type: "file", fileName: file.name, fileSize: file.size, hash, method,
    verdict: data.verdict || "unknown", score: null, malicious: data.malicious || 0,
    suspicious: data.suspicious || 0, total: data.total || 0, mock: !!data.mock,
    note: note || data.note || "", scannedAt: Date.now() };
  const next = [entry, ...history.filter((h) => h.id !== id)].slice(0, settings.historyLimit || 50);
  await chrome.storage.local.set({ history: next });
}

function renderFileResult(data, out) {
  const meta = VERDICT_META[data.verdict];
  out.appendChild(checkRow(data.verdict === "safe" ? "ok" : data.verdict === "suspicious" ? "warn" : "bad",
    `${data.malicious + data.suspicious}/${data.total} engines flagged this file`,
    meta.label + (data.mock ? " — " + data.note : "")));
  (data.engines || []).forEach((e) => out.appendChild(checkRow("bad", e.engine, e.name || "flagged")));
}

/* ---------- dashboard and reports ---------- */
function mergeRecords(history, downloadScans) {
  const ids = new Set(history.filter((x) => x.type === "download").map((x) => `${x.url}|${x.scannedAt}`));
  const legacyDownloads = downloadScans.filter((x) => !ids.has(`${x.url}|${x.scannedAt}`)).map((x) => ({ ...x, type: "download" }));
  return [...history, ...legacyDownloads].sort((a, b) => (b.scannedAt || 0) - (a.scannedAt || 0));
}

async function getRecords() {
  const { history = [], downloadScans = [] } = await chrome.storage.local.get(["history", "downloadScans"]);
  return mergeRecords(history, downloadScans);
}

async function renderDashboard() {
  const records = await getRecords();
  const pages = records.filter((r) => !r.type || r.type === "page");
  const files = records.filter((r) => r.type === "file");
  const downloads = records.filter((r) => r.type === "download");
  const risky = records.filter((r) => r.verdict === "suspicious" || r.verdict === "dangerous").length;
  const stats = [
    [records.length, "Total scans"], [pages.length, "Page scans"],
    [files.length, "Manual file scans"], [downloads.length, "Download scans"],
    [risky, "Suspicious / dangerous"],
  ];
  $("dashboardStats").innerHTML = "";
  stats.forEach(([value, label]) => {
    const card = document.createElement("div"); card.className = "stat-card";
    card.innerHTML = '<div class="value"></div><div class="caption"></div>';
    card.querySelector(".value").textContent = value;
    card.querySelector(".caption").textContent = label;
    $("dashboardStats").appendChild(card);
  });
  const recent = $("dashboardRecent"); recent.innerHTML = "";
  if (!records.length) { recent.innerHTML = '<div class="empty">Your scan activity will appear here.</div>'; return; }
  records.slice(0, 5).forEach((r) => {
    const item = document.createElement("div"); item.className = "report-line";
    const name = r.type === "file" ? r.fileName : r.type === "download" ? r.name : r.url;
    const meta = VERDICT_META[r.verdict] || VERDICT_META.unknown;
    item.innerHTML = '<strong></strong><span></span>';
    item.querySelector("strong").textContent = name || "Scan";
    item.querySelector("span").textContent = `${meta.label} · ${new Date(r.scannedAt || Date.now()).toLocaleString()}`;
    recent.appendChild(item);
  });
}

async function renderReportSummary() {
  const records = await getRecords();
  const suspicious = records.filter((r) => r.verdict === "suspicious").length;
  const dangerous = records.filter((r) => r.verdict === "dangerous").length;
  $("reportSummary").innerHTML = "";
  const line = document.createElement("div"); line.className = "report-line";
  line.textContent = `${records.length} scan records · ${suspicious} suspicious · ${dangerous} dangerous · ${records.filter((r) => r.verdict === "safe").length} safe`;
  $("reportSummary").appendChild(line);
}

$("generateReport").addEventListener("click", async () => {
  const records = await getRecords();
  await renderReportSummary();
  const preview = $("reportPreview"); preview.innerHTML = "";
  if (!records.length) {
    preview.innerHTML = '<div class="empty">No scan records are available for a report.</div>';
    msg($("reportMsg"), "info", "There are no scan records to include yet.");
    return;
  }
  records.slice(0, 10).forEach((r) => {
    const item = document.createElement("div"); item.className = "report-line";
    const name = r.type === "file" ? r.fileName : r.type === "download" ? r.name : r.url;
    const meta = VERDICT_META[r.verdict] || VERDICT_META.unknown;
    item.innerHTML = '<strong></strong><span></span>';
    item.querySelector("strong").textContent = name || "Scan";
    item.querySelector("span").textContent = `${r.type || "page"} · ${meta.label} · ${new Date(r.scannedAt || Date.now()).toLocaleString()}`;
    preview.appendChild(item);
  });
  msg($("reportMsg"), "ok", `Report generated with ${records.length} scan records. Export CSV to save the complete report.`);
});

$("exportReport").addEventListener("click", async () => {
  const records = await getRecords();
  if (!records.length) { msg($("reportMsg"), "info", "There are no scan records to export yet."); return; }
  const columns = ["type", "name", "url", "verdict", "score", "hash", "malicious", "suspicious", "total", "method", "scannedAt", "note"];
  const cell = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const rows = [columns.join(","), ...records.map((r) => {
    const values = { ...r, name: r.name || r.fileName || "", scannedAt: r.scannedAt ? new Date(r.scannedAt).toISOString() : "" };
    return columns.map((key) => cell(values[key])).join(",");
  })];
  const blob = new Blob(["\uFEFF" + rows.join("\r\n")], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a"); a.href = url; a.download = `cyber-barrier-report-${new Date().toISOString().slice(0,10)}.csv`;
  document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
  msg($("reportMsg"), "ok", `Exported ${records.length} scan records to CSV.`);
});

/* ---------- settings ---------- */
async function loadSettings() {
  const { apiKey = "", settings = {} } = await chrome.storage.local.get(["apiKey", "settings"]);
  $("key").value = apiKey;
  $("autoBlock").checked = !!settings.autoBlock;
  $("notifs").checked = settings.notifications !== false;
}
async function patchSettings(patch) {
  const { settings = {} } = await chrome.storage.local.get("settings");
  await chrome.storage.local.set({ settings: { ...settings, ...patch } });
}
$("autoBlock").addEventListener("change", (e) => patchSettings({ autoBlock: e.target.checked }));
$("notifs").addEventListener("change", (e) => patchSettings({ notifications: e.target.checked }));
$("saveKey").addEventListener("click", async () => {
  await chrome.storage.local.set({ apiKey: $("key").value.trim() });
  msg($("keyMsg"), "ok", "Key saved to this browser only.");
});
$("clearKey").addEventListener("click", async () => {
  await chrome.storage.local.remove("apiKey");
  $("key").value = "";
  msg($("keyMsg"), "info", "Key removed. Local heuristics keep working.");
});
$("verifyKey").addEventListener("click", async () => {
  const m = msg($("keyMsg"), "info", "Verifying…");
  try {
    const r = await verifyKey($("key").value.trim());
    m.className = "msg ok"; m.textContent = "Key is valid. " + r.quota;
  } catch (e) {
    m.className = "msg err"; m.textContent = e.message;
  }
});

load();
loadSettings();
renderDashboard();
renderReportSummary();
