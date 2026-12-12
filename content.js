// Cyber Barrier content script - reads DOM structure signals only.
// Never reads page text, form values, cookies or storage. Nothing leaves the browser.

(function () {
  if (window.top !== window || document.getElementById("cybershield-page-widget")) return;

  const BRANDS = ["paypal", "apple", "google", "microsoft", "netflix", "amazon", "facebook", "binance", "coinbase"];

  const host = document.createElement("div");
  host.id = "cybershield-page-widget";
  const root = host.attachShadow({ mode: "closed" });
  root.innerHTML = `
    <style>
      :host { all: initial; }
      * { box-sizing: border-box; }
      .launcher {
        position: fixed; right: 18px; top: 52%; z-index: 2147483647;
        width: 54px; height: 54px; padding: 0; border: 1px solid rgba(255,255,255,.2);
        border-radius: 17px; background: #101823; box-shadow: 0 10px 32px rgba(0,0,0,.34);
        display: grid; place-items: center; cursor: pointer; transition: transform .18s ease, box-shadow .18s ease;
      }
      .launcher:hover { transform: translateY(-2px) scale(1.04); box-shadow: 0 14px 38px rgba(0,0,0,.42); }
      .launcher:focus-visible { outline: 3px solid #2dd4bf; outline-offset: 3px; }
      .launcher img { width: 39px; height: 39px; object-fit: contain; }
      .status-dot { position: absolute; right: -2px; bottom: -2px; width: 15px; height: 15px; border: 3px solid #101823; border-radius: 50%; background: #94a3b8; }
      .panel {
        position: fixed; right: 18px; top: calc(52% + 66px); z-index: 2147483647;
        width: min(340px, calc(100vw - 28px)); max-height: min(500px, calc(100vh - 110px)); overflow: auto;
        color: #e5edf5; background: #101823; border: 1px solid #2a3949; border-radius: 8px;
        box-shadow: 0 18px 55px rgba(0,0,0,.42); font: 13px/1.45 system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
        opacity: 0; visibility: hidden; transform: translateY(-8px); transition: opacity .16s ease, transform .16s ease, visibility .16s;
      }
      .panel.open { opacity: 1; visibility: visible; transform: translateY(0); }
      .alert {
        position: fixed; right: 18px; top: 18px; z-index: 2147483647; width: min(360px, calc(100vw - 28px));
        display: none; grid-template-columns: 34px 1fr 28px; align-items: center; gap: 10px; padding: 12px;
        color: #fee2e2; background: #321719; border: 1px solid #ef4444; border-radius: 8px;
        box-shadow: 0 14px 44px rgba(0,0,0,.4); font: 13px/1.4 system-ui, -apple-system, sans-serif;
      }
      .alert.show { display: grid; }
      .alert-mark { width: 34px; height: 34px; display: grid; place-items: center; border-radius: 50%; color: #fff; background: #ef4444; font-size: 19px; font-weight: 900; }
      .alert strong { display: block; color: #fff; font-size: 13px; }
      .alert span { color: #fca5a5; font-size: 11px; }
      .alert-close { width: 28px; height: 28px; border: 0; border-radius: 5px; color: #fecaca; background: transparent; cursor: pointer; font-size: 18px; }
      .alert-close:hover { background: rgba(255,255,255,.1); }
      .head { display: flex; align-items: center; gap: 10px; padding: 14px 15px; border-bottom: 1px solid #263544; }
      .head img { width: 30px; height: 30px; }
      .brand { flex: 1; }
      .name { color: #f8fafc; font-size: 13px; font-weight: 800; }
      .host { max-width: 225px; color: #91a3b5; font-size: 11px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
      .close { width: 30px; height: 30px; border: 0; border-radius: 6px; color: #9fb0c0; background: transparent; cursor: pointer; font-size: 20px; }
      .close:hover { color: #f8fafc; background: #1b2937; }
      .verdict { display: flex; align-items: center; gap: 12px; padding: 15px; }
      .mark { width: 42px; height: 42px; border-radius: 50%; display: grid; place-items: center; font-size: 20px; font-weight: 800; background: rgba(148,163,184,.12); color: #94a3b8; }
      .verdict-copy { flex: 1; }
      .label { color: #f8fafc; font-size: 17px; font-weight: 750; }
      .caption { color: #91a3b5; font-size: 11px; }
      .score { min-width: 45px; text-align: center; color: #91a3b5; font-size: 10px; }
      .score b { display: block; color: #f8fafc; font-size: 20px; }
      .checks { padding: 0 15px 7px; }
      .check { display: grid; grid-template-columns: 9px 1fr; gap: 9px; padding: 8px 0; border-top: 1px solid #22303e; }
      .pip { width: 7px; height: 7px; margin-top: 5px; border-radius: 50%; background: #22c55e; }
      .check-title { color: #dce6ef; font-size: 12px; font-weight: 650; }
      .check-detail { color: #8295a7; font-size: 11px; }
      .actions { display: flex; gap: 8px; padding: 10px 15px 15px; }
      .action { flex: 1; min-height: 36px; border: 1px solid #33475a; border-radius: 6px; color: #dce6ef; background: #182532; font: 650 12px system-ui, sans-serif; cursor: pointer; }
      .action:hover { background: #213243; }
      .action:disabled { opacity: .6; cursor: wait; }
      @media (max-width: 520px) { .launcher { right: 12px; } .panel, .alert { right: 12px; } }
      @media (prefers-reduced-motion: reduce) { .launcher, .panel { transition: none; } }
    </style>
    <div class="alert" role="alert" aria-live="assertive">
      <div class="alert-mark">!</div><div><strong class="alert-title">High-risk page detected</strong><span class="alert-text">Cyber Barrier found multiple warning signs. Avoid entering passwords or payment details.</span></div>
      <button class="alert-close" type="button" aria-label="Dismiss alert">×</button>
    </div>
    <button class="launcher" type="button" aria-label="Open Cyber Barrier security status" title="Cyber Barrier security status">
      <img alt="" src="${chrome.runtime.getURL("icons/icon.png")}">
      <span class="status-dot"></span>
    </button>
    <aside class="panel" aria-label="Cyber Barrier security status">
      <div class="head">
        <img alt="" src="${chrome.runtime.getURL("icons/icon.png")}">
        <div class="brand"><div class="name">CYBER BARRIER</div><div class="host">${location.hostname}</div></div>
        <button class="close" type="button" aria-label="Close">×</button>
      </div>
      <div class="verdict">
        <div class="mark">…</div>
        <div class="verdict-copy"><div class="label">Scanning…</div><div class="caption">Checking this page locally</div></div>
        <div class="score"><b>–</b>RISK</div>
      </div>
      <div class="checks"></div>
      <div class="actions"><button class="action rescan" type="button">Re-scan page</button></div>
    </aside>`;
  (document.documentElement || document.body).appendChild(host);

  const launcher = root.querySelector(".launcher");
  const panel = root.querySelector(".panel");
  const close = root.querySelector(".close");
  const rescan = root.querySelector(".rescan");
  const alertBox = root.querySelector(".alert");
  let alertedUrl = "";

  launcher.addEventListener("click", () => {
    const open = panel.classList.toggle("open");
    launcher.setAttribute("aria-expanded", String(open));
  });
  close.addEventListener("click", () => {
    panel.classList.remove("open");
    launcher.setAttribute("aria-expanded", "false");
  });
  root.querySelector(".alert-close").addEventListener("click", () => alertBox.classList.remove("show"));

  function render(result) {
    if (!result) return;
    const palette = {
      safe: { color: "#22c55e", label: "Low risk", mark: "✓", caption: "No major warning signs found" },
      suspicious: { color: "#f59e0b", label: "Medium risk", mark: "!", caption: "Review these warning signs" },
      dangerous: { color: "#ef4444", label: "High risk", mark: "!", caption: "Avoid entering sensitive information" },
    };
    const meta = palette[result.verdict] || { color: "#94a3b8", label: "Unknown", mark: "?", caption: "Scan unavailable" };
    root.querySelector(".status-dot").style.background = meta.color;
    const mark = root.querySelector(".mark");
    mark.textContent = meta.mark;
    mark.style.color = meta.color;
    root.querySelector(".label").textContent = meta.label;
    root.querySelector(".label").style.color = meta.color;
    root.querySelector(".caption").textContent = meta.caption;
    root.querySelector(".score b").textContent = result.score;
    if (result.verdict === "dangerous" && alertedUrl !== result.url) {
      alertedUrl = result.url;
      alertBox.classList.add("show");
      panel.classList.add("open");
      launcher.setAttribute("aria-expanded", "true");
    } else if (result.verdict !== "dangerous") {
      alertBox.classList.remove("show");
    }
    const checks = root.querySelector(".checks");
    checks.replaceChildren();
    const findings = [...(result.urlFindings || []), ...(result.domFindings || [])];
    const rows = findings.length ? findings.slice(0, 4) : [{ label: "Local page checks passed", detail: "URL, forms, frames and scripts were inspected.", level: "ok" }];
    for (const finding of rows) {
      const row = document.createElement("div");
      row.className = "check";
      row.innerHTML = '<span class="pip"></span><div><div class="check-title"></div><div class="check-detail"></div></div>';
      row.querySelector(".pip").style.background = finding.level === "bad" ? "#ef4444" : finding.level === "warn" ? "#f59e0b" : "#22c55e";
      row.querySelector(".check-title").textContent = finding.label;
      row.querySelector(".check-detail").textContent = finding.detail || "";
      checks.appendChild(row);
    }
  }

  function collect() {
    const https = location.protocol === "https:";
    const host = location.hostname.toLowerCase();

    const forms = [...document.forms];
    const formTargets = [];
    let crossDomainForms = 0;
    for (const f of forms) {
      const action = f.getAttribute("action");
      if (!action) continue;
      try {
        const u = new URL(action, location.href);
        if (u.hostname && u.hostname !== location.hostname) {
          crossDomainForms++;
          formTargets.push(u.hostname);
        }
      } catch { /* ignore */ }
    }

    const iframes = [...document.querySelectorAll("iframe")];
    const hiddenIframes = iframes.filter((el) => {
      const r = el.getBoundingClientRect();
      const s = getComputedStyle(el);
      return r.width < 4 || r.height < 4 || s.display === "none" || s.visibility === "hidden" || Number(s.opacity) === 0;
    }).length;

    const scriptDomains = new Set();
    let mixedContent = 0;
    for (const el of document.querySelectorAll("script[src], img[src], link[href]")) {
      const raw = el.getAttribute("src") || el.getAttribute("href");
      if (!raw) continue;
      try {
        const u = new URL(raw, location.href);
        if (https && u.protocol === "http:") mixedContent++;
        if (el.tagName === "SCRIPT" && u.hostname && u.hostname !== location.hostname) scriptDomains.add(u.hostname);
      } catch { /* ignore */ }
    }

    const SENSITIVE = /(change|update|reset|delete|remove)[-_]?(email|password|pass|account|phone|2fa|mfa)|oauth\/authorize|\/authorize\?|transfer|withdraw|add[-_]?(admin|user|key)|api[-_]?key|logout|confirm|approve|grant|token=/i;
    const csrfTargets = [];
    for (const el of document.querySelectorAll("iframe[src], img[src], frame[src]")) {
      try {
        const u = new URL(el.getAttribute("src"), location.href);
        if (u.hostname === location.hostname || !SENSITIVE.test(u.pathname + u.search)) continue;
        const r = el.getBoundingClientRect(); const s = getComputedStyle(el);
        if (r.width < 4 || r.height < 4 || s.display === "none" || s.visibility === "hidden" || Number(s.opacity) < 0.1)
          csrfTargets.push(u.hostname + u.pathname);
      } catch { /* ignore */ }
    }
    let autoSubmitForms = 0;
    for (const f of forms) {
      const inputs = [...f.querySelectorAll("input, textarea, select")];
      const visible = inputs.filter((i) => i.type !== "hidden").length;
      let cross = false;
      try { cross = new URL(f.getAttribute("action") || "", location.href).hostname !== location.hostname; } catch { /* ignore */ }
      const hidden = f.offsetParent === null || getComputedStyle(f).display === "none";
      if (cross && inputs.length > 0 && visible === 0 && (hidden || (f.method || "").toLowerCase() === "post")) autoSubmitForms++;
    }
    const clickjackFrames = iframes.filter((el) => {
      const r = el.getBoundingClientRect(); const s = getComputedStyle(el);
      return r.width > 100 && r.height > 50 && Number(s.opacity) > 0 && Number(s.opacity) < 0.2;
    }).length;

    const passwordFields = document.querySelectorAll('input[type="password"]').length;
    const title = (document.title || "").toLowerCase();
    const brand = BRANDS.find((b) => title.includes(b) && !host.includes(b));

    return {
      https,
      passwordFields,
      crossDomainForms,
      formTargets,
      hiddenIframes,
      iframes: iframes.length,
      externalScriptDomains: scriptDomains.size,
      mixedContent,
      csrfFrames: csrfTargets.length,
      csrfTargets,
      autoSubmitForms,
      clickjackFrames,
      metaRefresh: !!document.querySelector('meta[http-equiv="refresh" i]'),
      brandMismatch: brand ? `Page title mentions "${brand}" but the domain is ${host}.` : null,
    };
  }

  async function send() {
    try {
      const response = await chrome.runtime.sendMessage({ type: "cybershield:dom", url: location.href, dom: collect() });
      render(response?.result);
    } catch { /* service worker asleep */ }
  }

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg?.type !== "cybershield:collect-dom") return;
    sendResponse({ dom: collect() });
  });

  rescan.addEventListener("click", async () => {
    rescan.disabled = true;
    rescan.textContent = "Scanning…";
    await send();
    rescan.disabled = false;
    rescan.textContent = "Re-scan page";
  });

  chrome.runtime.onMessage.addListener((msg) => {
    if (msg?.type !== "cybershield:alert") return;
    root.querySelector(".alert-title").textContent = msg.title;
    root.querySelector(".alert-text").textContent = msg.text;
    alertBox.style.background = msg.level === "safe" ? "#12291f" : msg.level === "suspicious" ? "#33270f" : "#321719";
    alertBox.style.borderColor = msg.level === "safe" ? "#22c55e" : msg.level === "suspicious" ? "#f59e0b" : "#ef4444";
    root.querySelector(".alert-mark").style.background = alertBox.style.borderColor;
    root.querySelector(".alert-mark").textContent = msg.level === "safe" ? "✓" : "!";
    alertBox.classList.add("show");
  });

  send();
  setTimeout(send, 2000);
})();
