// PhishShield Background Service Worker
const API_BASE = "http://localhost:8000/api/v1";

// ── Context menu ──────────────────────────────────────────────────────────────
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "scanPage",
    title: "🛡️ Scan this page with PhishShield",
    contexts: ["page", "link"]
  });
  chrome.contextMenus.create({
    id: "scanLink",
    title: "🔍 Scan this link with PhishShield",
    contexts: ["link"]
  });
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
  const urlToScan = info.linkUrl || tab.url;
  scanAndNotify(urlToScan);
});

// ── Auto-scan on navigation (optional, respects user setting) ─────────────────
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete" || !tab.url) return;
  if (tab.url.startsWith("chrome://") || tab.url.startsWith("chrome-extension://")) return;

  const settings = await chrome.storage.local.get(["autoScan"]);
  if (!settings.autoScan) return;

  const result = await callAPI(tab.url);
  if (!result) return;

  // Update badge
  chrome.action.setBadgeText({
    tabId,
    text: result.is_phishing ? "⚠" : "✓"
  });
  chrome.action.setBadgeBackgroundColor({
    tabId,
    color: result.is_phishing ? "#fc8181" : "#48bb78"
  });

  // Cache result for popup
  chrome.storage.local.set({
    [`scan_${tabId}`]: { ...result, timestamp: Date.now() }
  });

  // Notify if phishing
  if (result.is_phishing) {
    chrome.notifications.create({
      type: "basic",
      iconUrl: "../assets/icon48.png",
      title: "⚠️ PhishShield Warning",
      message: `Potential phishing detected! Risk: ${result.risk_level}`
    });
  }
});

// ── Scan from popup ───────────────────────────────────────────────────────────
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action === "scanUrl") {
    callAPI(message.url).then(sendResponse);
    return true; // async response
  }
  if (message.action === "getCachedResult") {
    chrome.storage.local.get([`scan_${message.tabId}`]).then(data => {
      sendResponse(data[`scan_${message.tabId}`] || null);
    });
    return true;
  }
});

async function callAPI(url) {
  try {
    const res = await fetch(`${API_BASE}/predict`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url })
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

async function scanAndNotify(url) {
  const result = await callAPI(url);
  if (!result) return;
  chrome.notifications.create({
    type: "basic",
    iconUrl: "../assets/icon48.png",
    title: result.is_phishing ? "⚠️ Phishing Detected" : "✅ URL is Safe",
    message: `${url.slice(0, 60)}... — Risk: ${result.risk_level} (${(result.probability*100).toFixed(1)}%)`
  });
}
