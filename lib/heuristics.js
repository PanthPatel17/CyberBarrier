// Cyber Barrier - local, client-side URL lexical heuristics.
// Nothing here makes a network request. Pure functions only.

const SUSPICIOUS_TLDS = [
  "zip", "mov", "xyz", "top", "gq", "tk", "ml", "cf", "ga", "work", "click",
  "country", "kim", "loan", "cricket", "review", "rest", "buzz", "monster",
];

const SHORTENERS = [
  "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
  "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly", "t.ly", "s.id",
];

const BRANDS = [
  "paypal", "apple", "google", "microsoft", "outlook", "office365", "netflix",
  "amazon", "facebook", "instagram", "whatsapp", "binance", "coinbase",
  "metamask", "chase", "hsbc", "dhl", "fedex", "steam", "roblox", "linkedin",
];

const SENSITIVE_WORDS = [
  "login", "signin", "verify", "verification", "secure", "account", "update",
  "confirm", "wallet", "recovery", "unlock", "billing", "invoice", "password",
];

const IPV4 = /^(\d{1,3}\.){3}\d{1,3}$/;

export function analyzeUrl(rawUrl) {
  const findings = [];
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    return { score: 0, findings: [{ id: "parse", label: "URL could not be parsed", weight: 0, level: "info" }] };
  }

  const host = url.hostname.toLowerCase();
  const labels = host.split(".");
  const tld = labels[labels.length - 1] || "";
  const full = rawUrl.toLowerCase();

  const add = (id, label, weight, detail, level = weight >= 20 ? "bad" : "warn") =>
    findings.push({ id, label, weight, detail, level });

  // Known threat list (includes Google Safe Browsing test pages).
  const KNOWN = [
    [/testsafebrowsing\.appspot\.com\/s\/phishing/, "Known phishing page"],
    [/testsafebrowsing\.appspot\.com\/s\/malware/, "Known malware page"],
    [/testsafebrowsing\.appspot\.com\/s\/(unwanted|uws)/, "Known unwanted-software page"],
    [/testsafebrowsing\.appspot\.com\/s\/(harmful|image_small|image_medium|image_large|bad_css|bad_javascript|trick_to_bill|content)/, "Known harmful page"],
    [/testsafebrowsing\.appspot\.com\/s\/(badrep|unknown_exe|.*\.(exe|apk|zip|dmg|msi))/, "Known dangerous download"],
    [/testsafebrowsing\.appspot\.com\/(apiv4|v4)\//, "Known threat test resource"],
  ];
  for (const [re, label] of KNOWN) {
    if (re.test(full)) { add("known", label, 100, "This address is on a known threat list.", "bad"); break; }
  }

  if (url.protocol !== "https:") {
    add("http", "Page is not served over HTTPS", 20, "Traffic can be read or modified in transit.");
  }

  if (IPV4.test(host)) {
    add("ip", "Host is a raw IP address", 25, "Legitimate sites almost always use a domain name.");
  }

  if (labels.length > 4) {
    add("subdomains", `Unusually deep subdomain chain (${labels.length} labels)`, 12,
      "Attackers nest brand names in subdomains to look legitimate.");
  }

  if (rawUrl.length > 100) {
    add("length", `Very long URL (${rawUrl.length} characters)`, 8, "Long URLs often hide the true destination.");
  }

  if (host.includes("xn--")) {
    add("punycode", "Punycode / homograph characters in domain", 25,
      "The domain uses non-Latin characters that can imitate a real brand.");
  }

  const isShortener = SHORTENERS.some((domain) => host === domain || host.endsWith("." + domain));
  if (isShortener) {
    add("shortener", "URL shortener service", 15, "The real destination is hidden behind a redirect.");
  }

  if (SUSPICIOUS_TLDS.includes(tld)) {
    add("tld", `Uncommon top-level domain (.${tld})`, 12, "This TLD is heavily abused for throwaway domains.");
  }

  const registrable = labels.slice(-2).join(".");
  const brandHit = BRANDS.find((b) => host.includes(b));
  if (brandHit && !registrable.startsWith(brandHit + ".")) {
    add("brand", `Brand name "${brandHit}" appears outside the main domain`, 25,
      `The real owner of this page is ${registrable}, not ${brandHit}.`);
  }

  const brandTypo = BRANDS.find((b) => !host.includes(b) && levenshtein(labels.slice(-2)[0] || "", b) === 1);
  if (brandTypo) {
    add("typosquat", `Domain closely resembles "${brandTypo}"`, 25, "Possible typosquatting.");
  }

  if ((host.match(/-/g) || []).length >= 3) {
    add("hyphens", "Many hyphens in the domain name", 8, "Common in generated phishing domains.");
  }

  const words = SENSITIVE_WORDS.filter((w) => full.includes(w));
  if (words.length >= 2) {
    add("keywords", `Credential-related keywords in URL (${words.slice(0, 3).join(", ")})`, 10,
      "Phishing pages frequently stuff these words into the URL.");
  }

  if (url.search.includes("http") || url.search.includes("%3A%2F%2F")) {
    add("openredirect", "Another URL is embedded in the query string", 12, "Possible open-redirect abuse.");
  }

  if (url.port && !["80", "443", ""].includes(url.port)) {
    add("port", `Non-standard port (${url.port})`, 10, "Unusual for a public website.");
  }

  const score = findings.reduce((s, f) => s + f.weight, 0);
  return { score, findings };
}

export function analyzeDom(dom) {
  const findings = [];
  if (!dom) return { score: 0, findings };
  const add = (id, label, weight, detail, level = weight >= 20 ? "bad" : "warn") =>
    findings.push({ id, label, weight, detail, level });

  if (dom.passwordFields > 0 && !dom.https) {
    add("insecureform", "Password field on a non-HTTPS page", 30,
      "Credentials typed here would travel unencrypted.");
  }
  if (dom.crossDomainForms > 0) {
    add("formaction", `${dom.crossDomainForms} form(s) submit to a different domain`, 22,
      (dom.formTargets || []).slice(0, 3).join(", "));
  }
  if (dom.hiddenIframes > 0) {
    add("hiddeniframe", `${dom.hiddenIframes} hidden iframe(s)`, 18, "Often used for clickjacking or drive-by loads.");
  }
  if (dom.externalScriptDomains > 8) {
    add("scripts", `Scripts loaded from ${dom.externalScriptDomains} external domains`, 10,
      "A very wide third-party surface.");
  }
  if (dom.mixedContent > 0) {
    add("mixed", `${dom.mixedContent} insecure (http) resource(s) on an HTTPS page`, 12, "Mixed content weakens HTTPS.");
  }
  if (dom.metaRefresh) {
    add("metarefresh", "Page auto-redirects via meta refresh", 10, "Used to chain visitors through cloaking pages.");
  }
  if (dom.passwordFields > 0 && dom.brandMismatch) {
    add("brandmismatch", "Login form mentions a brand that does not own this domain", 20, dom.brandMismatch);
  }
  if (dom.csrfFrames > 0) {
    add("csrfframe", `${dom.csrfFrames} hidden frame/image hitting an account-action URL`, 35,
      "Possible CSRF / one-click account takeover: " + (dom.csrfTargets || []).slice(0, 2).join(", "));
  }
  if (dom.autoSubmitForms > 0) {
    add("autosubmit", `${dom.autoSubmitForms} hidden auto-submitting form(s)`, 30,
      "Forms with only hidden fields posting to another site can change your account without a click.");
  }
  if (dom.clickjackFrames > 0) {
    add("clickjack", `${dom.clickjackFrames} invisible overlay frame(s)`, 25,
      "A transparent frame over the page can trick you into clicking buttons on another site (clickjacking).");
  }
  const score = findings.reduce((s, f) => s + f.weight, 0);
  return { score, findings };
}

export function verdictFor(score) {
  if (score >= 45) return "dangerous";
  if (score >= 20) return "suspicious";
  return "safe";
}

export const VERDICT_META = {
  safe: { label: "Safe", color: "#10b981", badge: "", risk: "Low" },
  suspicious: { label: "Suspicious", color: "#f59e0b", badge: "!", risk: "Medium" },
  dangerous: { label: "Dangerous", color: "#ef4444", badge: "!!", risk: "High" },
  unknown: { label: "Not scanned", color: "#64748b", badge: "", risk: "Unknown" },
};

function levenshtein(a, b) {
  if (!a || !b) return 99;
  const m = a.length, n = b.length;
  const d = Array.from({ length: m + 1 }, (_, i) => [i, ...Array(n).fill(0)]);
  for (let j = 0; j <= n; j++) d[0][j] = j;
  for (let i = 1; i <= m; i++)
    for (let j = 1; j <= n; j++)
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return d[m][n];
}
