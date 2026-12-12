// Cyber Barrier service worker - scan orchestration, badge + history.
import { lookupHash, scanUrl } from "./lib/virustotal.js";
import { analyzeUrl, analyzeDom, verdictFor, VERDICT_META } from "./lib/heuristics.js";

const DEFAULT_SETTINGS = { autoBlock: false, notifications: true, autoScanDownloads: true, historyLimit: 50 };
const results = new Map(); // tabId -> result

async function getSettings() {
  const { settings } = await chrome.storage.local.get("settings");
  return { ...DEFAULT_SETTINGS, ...(settings || {}) };
}

function skip(url) {
  return !url || !/^https?:/i.test(url);
}

async function setBadge(tabId, verdict) {
  const meta = VERDICT_META[verdict] || VERDICT_META.unknown;
  await chrome.action.setBadgeText({ tabId, text: meta.badge });
  await chrome.action.setBadgeBackgroundColor({ tabId, color: meta.color });
  await chrome.action.setTitle({ tabId, title: `Cyber Barrier — ${meta.label}` });
}

async function saveHistory(entry) {
  const settings = await getSettings();
  const { history = [] } = await chrome.storage.local.get("history");
  const type = entry.type || "page";
  // Keep the original one-latest-entry-per-URL behaviour for page scans,
  // while retaining every individual file/download scan as its own record.
  const retained = type === "page"
    ? history.filter((h) => (h.type || "page") !== "page" || h.url !== entry.url)
    : history;
  const next = [{ ...entry, type }, ...retained].slice(0, settings.historyLimit);
  await chrome.storage.local.set({ history: next });
}

async function collectDom(tabId) {
  // Injecting a second copy of content.js is harmless (the widget guard prevents
  // duplication); then request a fresh DOM snapshot from the existing script.
  await chrome.scripting.executeScript({ target: { tabId }, files: ["content.js"] }).catch(() => {});
  const response = await chrome.tabs.sendMessage(tabId, { type: "cybershield:collect-dom" }).catch(() => null);
  return response?.dom || null;
}

async function evaluate(tabId, url, dom) {
  const urlPart = analyzeUrl(url);
  const domPart = analyzeDom(dom);
  const score = urlPart.score + domPart.score;
  const verdict = verdictFor(score);
  const result = {
    url,
    score,
    verdict,
    urlFindings: urlPart.findings,
    domFindings: domPart.findings,
    domScanned: !!dom,
    https: url.startsWith("https:"),
    scannedAt: Date.now(),
  };
  results.set(tabId, result);
  await setBadge(tabId, verdict);
  await saveHistory({ url, verdict, score, scannedAt: result.scannedAt });

  const settings = await getSettings();
  if (verdict === "dangerous") {
    if (settings.autoBlock) {
      const target = chrome.runtime.getURL(`blocked.html?url=${encodeURIComponent(url)}&score=${score}`);
      chrome.tabs.update(tabId, { url: target });
      return result;
    }
    if (settings.notifications) {
      chrome.notifications.create("cs-" + tabId, {
        type: "basic",
        iconUrl: "icons/icon.png",
        title: "Cyber Barrier: high-risk page",
        message: `${new URL(url).hostname} triggered ${urlPart.findings.length + domPart.findings.length} warning signs. Click the shield icon for details.`,
        priority: 1,
      });
    }
  }
  return result;
}

// ---- Automatic VirusTotal URL check on every navigation / redirect ----
const vtMem = new Map(); // url -> { vt, at }
let lastVtCall = 0;
const VT_GAP_MS = 15000; // free keys allow ~4 requests/minute
const VT_TTL_MS = 60 * 60 * 1000;

async function vtCheckUrl(tabId, url) {
  const settings = await getSettings();
  if (settings.autoVtUrls === false) return;
  let vt = vtMem.get(url);
  if (!vt || Date.now() - vt.at > VT_TTL_MS) {
    if (Date.now() - lastVtCall < VT_GAP_MS) return; // respect rate limit
    lastVtCall = Date.now();
    try { vt = { vt: await scanUrl(url), at: Date.now() }; } catch { return; }
    vtMem.set(url, vt);
  }
  const r = vt.vt;
  if (!r || r.mock) return; // no key: never flag on demo data
  const result = results.get(tabId);
  if (!result || result.url !== url) return;
  result.vt = r;
  if (r.verdict === "safe") return;
  const flagged = `${r.malicious + r.suspicious}/${r.total} engines flagged`;
  result.urlFindings = [
    { id: "vt", label: `VirusTotal: ${flagged} this page as phishing/malicious`, weight: r.verdict === "dangerous" ? 100 : 25, level: "bad",
      detail: (r.engines || []).slice(0, 3).map((e) => `${e.engine}: ${e.name}`).join(", ") },
    ...result.urlFindings.filter((f) => f.id !== "vt"),
  ];
  if (r.verdict === "dangerous" || result.verdict === "safe") result.verdict = r.verdict;
  await setBadge(tabId, result.verdict);
  await saveHistory({ url, verdict: result.verdict, score: result.score, scannedAt: Date.now() });
  await alertTab(tabId, {
    level: r.verdict,
    title: r.verdict === "dangerous" ? "Phishing page flagged by VirusTotal" : "VirusTotal flagged this page",
    text: `${new URL(url).hostname}: ${flagged}. Do not enter passwords or payment details.`,
  });
  if (settings.notifications) {
    chrome.notifications.create("cs-vt-" + tabId, { type: "basic", iconUrl: "icons/icon.png", title: "Cyber Barrier: phishing page", message: `${new URL(url).hostname} — ${flagged}`, priority: 2 });
  }
}

chrome.tabs.onUpdated.addListener(async (tabId, info, tab) => {
  if (info.status !== "loading" || skip(tab.url)) return;
  await evaluate(tabId, tab.url, null);
});

chrome.tabs.onUpdated.addListener((tabId, info, tab) => {
  if (info.status !== "complete" || skip(tab.url)) return;
  vtCheckUrl(tabId, tab.url).catch(() => {});
});

chrome.tabs.onRemoved.addListener((tabId) => results.delete(tabId));

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    if (msg?.type === "cybershield:dom" && sender.tab?.id != null) {
      const result = await evaluate(sender.tab.id, msg.url, msg.dom);
      sendResponse({ ok: true, result });
      return;
    }
    if (msg?.type === "cybershield:get") {
      const tabId = msg.tabId;
      let result = results.get(tabId);
      const tab = await chrome.tabs.get(tabId).catch(() => null);
      if (tab && !skip(tab.url)) {
        if (!result) result = await evaluate(tabId, tab.url, null);
        if (!result.domScanned && tab.status === "complete") {
          const dom = await collectDom(tabId);
          if (dom) result = await evaluate(tabId, tab.url, dom);
        }
      }
      sendResponse({ result: result || null });
      return;
    }
    if (msg?.type === "cybershield:rescan") {
      const tab = await chrome.tabs.get(msg.tabId).catch(() => null);
      if (tab && !skip(tab.url)) {
        const dom = await collectDom(tab.id);
        const result = await evaluate(tab.id, tab.url, dom);
        sendResponse({ result });
      } else sendResponse({ result: null });
      return;
    }
    sendResponse({});
  })();
  return true;
});

chrome.runtime.onInstalled.addListener(async () => {
  const { settings } = await chrome.storage.local.get("settings");
  if (!settings) await chrome.storage.local.set({ settings: DEFAULT_SETTINGS });
});

// ---- Automatic download scanning (hash sent to VirusTotal, never the file) ----
const MAX_HASH_BYTES = 64 * 1024 * 1024;

async function sha256Hex(buf) {
  const d = await crypto.subtle.digest("SHA-256", buf);
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function alertTab(tabId, payload) {
  if (tabId == null || tabId < 0) return;
  chrome.tabs.sendMessage(tabId, { type: "cybershield:alert", ...payload }).catch(() => {});
}

async function findSourceTab(item) {
  const ref = item.referrer || item.finalUrl || item.url;
  for (const [tabId, r] of results) {
    try { if (new URL(r.url).hostname === new URL(ref).hostname) return { tabId, result: r }; } catch { /* ignore */ }
  }
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  return { tabId: tab?.id, result: tab ? results.get(tab.id) : null };
}

async function scanDownload(item) {
  const settings = await getSettings();
  if (!settings.autoScanDownloads) return;
  const url = item.finalUrl || item.url;
  if (!/^https?:/i.test(url)) return;
  const { tabId, result: pageResult } = await findSourceTab(item);
  const fileUrlRisk = verdictFor(analyzeUrl(url).score);
  const risky = pageResult?.verdict === "dangerous" || pageResult?.verdict === "suspicious" || fileUrlRisk !== "safe";
  const name = (item.filename || url).split(/[\\/]/).pop();

  await alertTab(tabId, { level: "suspicious", title: "Scanning download…", text: `${name} is being checked with VirusTotal by its file hash.` });

  let vt = null, hash = "", method = "hash";
  try {
    const res = await fetch(url, { credentials: "include" });
    const buf = await res.arrayBuffer();
    if (buf.byteLength <= MAX_HASH_BYTES) {
      hash = await sha256Hex(buf);
      vt = await lookupHash(hash);
    }
  } catch { /* fall back to URL reputation */ }
  if (!vt) { method = "url"; try { vt = await scanUrl(url); } catch (e) { vt = { error: e.message }; } }

  let verdict = vt?.verdict || "unknown";
  if (verdict === "safe" && risky) verdict = "suspicious";
  const flagged = vt && !vt.error ? `${(vt.malicious || 0) + (vt.suspicious || 0)}/${vt.total} engines flagged` : "VirusTotal unavailable";
  const why = risky ? " Downloaded from a risky page." : "";
  const title = verdict === "dangerous" ? "Dangerous download detected!" : verdict === "suspicious" ? "Be careful with this download" : verdict === "safe" ? "Download looks clean" : "Download could not be verified";
  const text = `${name}: ${flagged} (by ${method}).${why}${vt?.mock ? " Demo result — add a VirusTotal key for real data." : ""}${verdict === "dangerous" ? " Do not open it — delete the file." : ""}`;

  let deleted = false;
  if (verdict === "dangerous" || verdict === "suspicious") {
    try { await chrome.downloads.removeFile(item.id); deleted = true; } catch { /* already gone */ }
    try { await chrome.downloads.erase({ id: item.id }); } catch { /* ignore */ }
  }
  const finalText = deleted ? `${text} The file was deleted automatically.` : text;
  await alertTab(tabId, { level: verdict === "unknown" ? "suspicious" : verdict, title: deleted ? "Risky download deleted" : title, text: finalText });
  if (settings.notifications && verdict !== "safe") {
    chrome.notifications.create("cs-dl-" + item.id, { type: "basic", iconUrl: "icons/icon.png", title: "Cyber Barrier: " + title, message: text, priority: 2 });
  }
  const scannedAt = Date.now();
  const downloadEntry = { type: "download", name, url, hash, verdict, flagged, scannedAt };
  await saveHistory(downloadEntry);
  const { downloadScans = [] } = await chrome.storage.local.get("downloadScans");
  await chrome.storage.local.set({ downloadScans: [downloadEntry, ...downloadScans].slice(0, 50) });
}

chrome.downloads.onChanged.addListener(async (delta) => {
  if (delta.state?.current !== "complete") return;
  const [item] = await chrome.downloads.search({ id: delta.id });
  if (item) scanDownload(item).catch(() => {});
});
