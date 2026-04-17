const API_BASE = "http://localhost:8000/api/v1";

const $ = id => document.getElementById(id);

const STATES = { scanning: "state-scanning", result: "state-result", error: "state-error" };

function setState(active) {
  Object.values(STATES).forEach(id => $( id).classList.add("hidden"));
  $(STATES[active]).classList.remove("hidden");
}

function truncate(url, n = 50) {
  return url.length > n ? url.slice(0, n) + "…" : url;
}

async function checkApiStatus() {
  try {
    const res = await fetch(`${API_BASE.replace("/v1", "")}/api/v1/health`, { signal: AbortSignal.timeout(3000) });
    if (res.ok) {
      $("api-status").textContent = "● API online";
      $("api-status").classList.remove("offline");
    } else {
      throw new Error();
    }
  } catch {
    $("api-status").textContent = "● API offline";
    $("api-status").classList.add("offline");
  }
}

function renderResult(result) {
  const prob = result.probability;
  const isPhishing = result.is_phishing;

  // Verdict card
  const card = document.querySelector(".verdict-card");
  card.className = "verdict-card " + (isPhishing ? "danger" : "safe");
  $("verdict-icon").textContent = isPhishing ? "⚠️" : "✅";
  $("verdict-text").textContent = isPhishing ? "PHISHING DETECTED" : "SAFE URL";
  $("verdict-text").className = "verdict-text " + (isPhishing ? "danger" : "safe");
  $("verdict-sub").textContent = `Risk: ${result.risk_level} · Confidence: ${result.confidence}`;

  // Probability bar
  $("prob-pct").textContent = `${(prob * 100).toFixed(1)}%`;
  const fill = $("prob-fill");
  fill.style.width = `${prob * 100}%`;
  // Color: green at low, red at high
  const hue = Math.round(120 - prob * 120);
  fill.style.background = `hsl(${hue}, 75%, 55%)`;

  // Indicators
  const features = result.features || {};
  const indicators = [
    { label: "HTTPS",          val: features.uses_https === 1,              good: features.uses_https === 1 },
    { label: "Suspicious TLD", val: features.is_suspicious_tld === 1,       bad: features.is_suspicious_tld === 1 },
    { label: "IP Address",     val: features.has_ip_address === 1,          bad: features.has_ip_address === 1 },
    { label: "URL Shortener",  val: features.is_url_shortener === 1,        bad: features.is_url_shortener === 1 },
    { label: "Login Keyword",  val: features.has_login_keyword === 1,       bad: features.has_login_keyword === 1 },
    { label: "Subdomains",     val: `${features.num_subdomains || 0}`,      neutral: true },
  ];

  $("indicators").innerHTML = indicators.map(ind => {
    const dot = ind.bad && ind.val ? "dot-danger"
              : ind.good && ind.val ? "dot-safe"
              : ind.val === true ? "dot-warn"
              : ind.val === false ? "dot-muted"
              : "dot-muted";
    const display = typeof ind.val === "boolean"
      ? (ind.val ? "Yes" : "No")
      : ind.val;
    return `<div class="indicator">
      <div class="dot ${dot}"></div>
      <span><b>${ind.label}</b>: ${display}</span>
    </div>`;
  }).join("");

  setState("result");
}

async function scanUrl(url) {
  setState("scanning");
  $("current-url").textContent = truncate(url);

  try {
    const res = await fetch(`${API_BASE}/predict`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
      signal: AbortSignal.timeout(10000)
    });
    if (!res.ok) throw new Error(`API error ${res.status}`);
    const data = await res.json();

    // Cache
    await chrome.storage.local.set({ lastScan: { ...data, timestamp: Date.now() } });

    renderResult(data);
  } catch (err) {
    setState("error");
    $("error-msg").textContent = err.message.includes("fetch")
      ? "Cannot reach PhishShield API. Is it running on port 8000?"
      : `Error: ${err.message}`;
  }
}

// ── Init ──────────────────────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", async () => {
  checkApiStatus();

  // Load auto-scan toggle state
  const { autoScan } = await chrome.storage.local.get(["autoScan"]);
  $("auto-scan-toggle").checked = !!autoScan;
  $("auto-scan-toggle").addEventListener("change", e => {
    chrome.storage.local.set({ autoScan: e.target.checked });
  });

  // Get current tab URL
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const url = tab.url;

  if (!url || url.startsWith("chrome://") || url.startsWith("chrome-extension://")) {
    setState("error");
    $("error-msg").textContent = "Cannot scan browser internal pages.";
    return;
  }

  $("current-url").textContent = truncate(url);
  await scanUrl(url);

  // Rescan button
  $("btn-rescan").addEventListener("click", () => scanUrl(url));

  // Details button — open dashboard with URL prefilled
  $("btn-details").addEventListener("click", () => {
    chrome.tabs.create({ url: `http://localhost:8501` });
  });

  // Retry button
  $("btn-retry").addEventListener("click", () => scanUrl(url));
});
