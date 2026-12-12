# 🛡️ Cyber Barrier

**Real-time web security scanner for Chrome — local phishing/malware heuristics plus optional VirusTotal reputation lookups.**

Cyber Barrier watches pages and completed downloads, scoring risk with local analysis. Reputation lookups contact VirusTotal only when you explicitly request a check or enable the related automatic setting. No telemetry or tracking is used.

---

## ✨ Features

### Layer 1 — URL analysis (local)

Runs before the page even loads. Flags raw IP hosts, deep subdomains, punycode/homograph characters, typosquatting of well-known brands, URL shorteners, rare TLDs, credential-keyword paths (`login`, `verify`, `account`…), and unusual ports.

### Layer 2 — DOM analysis (local)

After the page loads, it inspects the real page for password fields served over plain HTTP, forms posting credentials to a foreign domain, hidden iframes, mixed content, an unusually wide third-party script surface, and meta-refresh redirects.

### Layer 3 — Reputation (optional, on your click)

Send the URL (or a file's SHA-256 hash) to [VirusTotal](https://www.virustotal.com)'s 70+ engine database using **your own free API key**. The extension never contacts VirusTotal on its own unless you enable the automatic URL check in settings.

### Bonus — Download scanner

Completed downloads are hashed locally with SHA-256 and the **hash only** (never the file itself) is looked up on VirusTotal. Dangerous or suspicious files can be **deleted automatically** the moment the scan completes.

### Also included

- 🚦 Per-tab toolbar badge: **Safe / Suspicious / Dangerous** at a glance
- 🔔 Desktop notification when a high-risk page or download is detected
- 🚫 Optional auto-block: high-risk pages are redirected to a warning screen you can bypass
- 🕓 Unified scan history for pages, manual file scans, and completed downloads
- 📁 Manual file scanner (hashed locally first)
- 📊 Dashboard with scan totals and recent activity
- 🧾 Local CSV security report export

---



## 📦 Installation (from source)

1. Clone your Cyber Barrier repository:
  ```bash
   git clone <repository-url>
  ```
2. Unzip / open the folder.
3. Open `chrome://extensions` in Chrome (or any Chromium browser: Edge, Brave, Arc, Opera).
4. Enable **Developer mode** (toggle in the top-right).
5. Click **Load unpacked** and select the `cyber-barrier` folder.

> One-click install is only possible via the Chrome Web Store; unpacked loading works in all Chromium browsers.

---



## 🔑 Optional: VirusTotal setup

1. Create a free account at [virustotal.com](https://www.virustotal.com) and copy your API key (Profile → API key).
2. Click the Cyber Barrier icon → **Settings** tab → paste the key → **Save** → **Verify key**.

Free keys allow ~4 requests/minute; Cyber Barrier automatically spaces requests 15 s apart to respect that limit. Your key is stored only in this browser's extension storage and is sent nowhere except directly to `virustotal.com`.

---



## 🧠 How scoring works

Findings from Layer 1 and Layer 2 each carry a weighted score. The sum maps to a verdict:


| Verdict      | Badge | Meaning                                 |
| ------------ | ----- | --------------------------------------- |
| `safe`       | ✓     | No warning signs found                  |
| `suspicious` | !     | Some warning signs — review the details |
| `dangerous`  | ✕     | Multiple strong warning signs           |


Heuristics can be wrong in **both** directions, so every flag shows *why* it fired. Treat Cyber Barrier as guidance, not a verdict.

---



## 🔒 Privacy

- **No telemetry. No accounts. No page content collected.**
- All local data (settings, history, scan results) lives in `chrome.storage.local` on your machine.
- Network calls happen **only** when you explicitly scan with VirusTotal, when you enable the automatic VirusTotal URL check, or for download hash lookups (if enabled) — always straight to VirusTotal with your key.



### Permissions used


| Permission                           | Why                                                                                   |
| ------------------------------------ | ------------------------------------------------------------------------------------- |
| `tabs`, `webNavigation`, `activeTab` | Detect page loads/redirects and attach the verdict badge to the right tab             |
| `scripting`                          | Inject the DOM analyzer when you re-run a scan                                        |
| `storage`                            | Save your settings, API key and history locally                                       |
| `notifications`                      | Warn you about high-risk pages and downloads                                          |
| `downloads`                          | Hash-scan completed downloads and delete dangerous ones                               |
| `<all_urls>` (host)                  | The scanner needs to see every page you visit — data stays local per the policy above |


---



## 🗂️ Project structure

```
cyber-barrier/
├── manifest.json      # MV3 manifest
├── background.js      # Service worker: scan orchestration, badge, history, download scanner
├── content.js         # Content script: DOM analysis, in-page alerts
├── popup.html/css/js  # Toolbar popup: dashboard, scans, history, reports, settings
├── options.html/js    # Full settings page
├── blocked.html/js    # Auto-block warning page
├── lib/
│   ├── heuristics.js  # URL + DOM heuristic engines and verdict logic
│   └── virustotal.js  # VirusTotal API client (URL scan, hash lookup)
└── icons/
    ├── icon.png       # Shield mark for browser toolbar
    └── logo.png       # Full Cyber Barrier logo artwork
```

---



## 🤝 Contributing

Issues and pull requests are welcome! Ideas that would help:

- New URL/DOM heuristic signals (with sensible weights)
- Support for Firefox (Manifest V3 WebExtensions)
- Local blocklist/allowlist import/export



## 📄 License

MIT — see [LICENSE](LICENSE).

## ⚠️ Disclaimer

Cyber Barrier is a heuristic aid, not antivirus software. It cannot guarantee any page or file is safe. Always use it alongside a real antivirus and your own judgment.