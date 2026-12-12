// CyberShield - VirusTotal client. Only ever called on explicit user action.
// If no API key is stored, the functions return a clearly-labelled mock result
// so the UI is fully testable during development.

const BASE = "https://www.virustotal.com/api/v3";

export async function getApiKey() {
  const { apiKey } = await chrome.storage.local.get("apiKey");
  return apiKey || "";
}

function statsToVerdict(stats) {
  const malicious = (stats.malicious || 0) + (stats.suspicious || 0);
  const total = Object.values(stats).reduce((a, b) => a + b, 0);
  return {
    malicious: stats.malicious || 0,
    suspicious: stats.suspicious || 0,
    harmless: stats.harmless || 0,
    undetected: stats.undetected || 0,
    total,
    verdict: (stats.malicious || 0) >= 3 ? "dangerous" : malicious > 0 ? "suspicious" : "safe",
  };
}

function mock(kind) {
  return {
    mock: true,
    kind,
    malicious: 0,
    suspicious: 0,
    harmless: 63,
    undetected: 27,
    total: 90,
    engines: [],
    verdict: "safe",
    note: "Demo result — add your VirusTotal API key in Settings for real data.",
  };
}

async function vtFetch(path, key, init = {}) {
  const res = await fetch(BASE + path, {
    ...init,
    headers: { "x-apikey": key, ...(init.headers || {}) },
  });
  if (res.status === 401 || res.status === 403) throw new Error("Invalid or unauthorized API key.");
  if (res.status === 429) throw new Error("VirusTotal rate limit reached. Try again in a minute.");
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`VirusTotal error (HTTP ${res.status}).`);
  return res.json();
}

export async function verifyKey(key) {
  if (!key) throw new Error("Enter a key first.");
  const data = await vtFetch("/users/" + encodeURIComponent(key) + "/overall_quotas", key).catch(async (e) => {
    // Some keys cannot read quotas; fall back to a harmless lookup.
    await vtFetch("/domains/virustotal.com", key);
    if (String(e.message).includes("Invalid")) throw e;
    return null;
  });
  const q = data?.data?.api_requests_daily;
  return {
    valid: true,
    quota: q ? `${q.user?.used ?? 0} / ${q.user?.allowed ?? "?"} requests used today` : "Key is valid (quota not exposed).",
  };
}

const urlId = (url) => btoa(url).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");

export async function scanUrl(url) {
  const key = await getApiKey();
  if (!key) return mock("url");
  let data = await vtFetch("/urls/" + urlId(url), key);
  if (!data) {
    await vtFetch("/urls", key, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "url=" + encodeURIComponent(url),
    });
    await new Promise((r) => setTimeout(r, 6000));
    data = await vtFetch("/urls/" + urlId(url), key);
  }
  if (!data) throw new Error("No VirusTotal record yet. Try again shortly.");
  const attrs = data.data.attributes;
  return {
    ...statsToVerdict(attrs.last_analysis_stats || {}),
    engines: namedDetections(attrs.last_analysis_results),
  };
}

export async function lookupHash(hash) {
  const key = await getApiKey();
  if (!key) return mock("file");
  const data = await vtFetch("/files/" + hash, key);
  if (!data) return null;
  const attrs = data.data.attributes;
  return {
    ...statsToVerdict(attrs.last_analysis_stats || {}),
    engines: namedDetections(attrs.last_analysis_results),
    name: attrs.meaningful_name || "",
  };
}

export async function uploadFile(file) {
  const key = await getApiKey();
  if (!key) return mock("file");
  const form = new FormData();
  form.append("file", file);
  const res = await fetch(BASE + "/files", { method: "POST", headers: { "x-apikey": key }, body: form });
  if (!res.ok) throw new Error(`Upload failed (HTTP ${res.status}).`);
  const { data } = await res.json();
  for (let i = 0; i < 20; i++) {
    await new Promise((r) => setTimeout(r, 5000));
    const a = await vtFetch("/analyses/" + data.id, key);
    if (a?.data?.attributes?.status === "completed") {
      return {
        ...statsToVerdict(a.data.attributes.stats || {}),
        engines: namedDetections(a.data.attributes.results),
      };
    }
  }
  throw new Error("Scan is still running at VirusTotal. Check back later.");
}

function namedDetections(results) {
  if (!results) return [];
  return Object.values(results)
    .filter((r) => r.category === "malicious" || r.category === "suspicious")
    .map((r) => ({ engine: r.engine_name, name: r.result }))
    .slice(0, 25);
}

export async function sha256(file) {
  const buf = await file.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
