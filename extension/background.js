function isHttpUrl(url) {
  return typeof url === "string" && (url.startsWith("http://") || url.startsWith("https://"));
}

function tryExtractUrlFromGoogleSearch(tabUrl) {
  try {
    const parsed = new URL(tabUrl);
    if (!parsed.hostname.includes("google.")) {
      return null;
    }
    const query = parsed.searchParams.get("q");
    if (!query) {
      return null;
    }
    const trimmed = query.trim();
    const domainLike = /^[a-zA-Z0-9]([a-zA-Z0-9-]*\.)+[a-zA-Z]{2,}\/?$/;
    if (!domainLike.test(trimmed)) {
      return null;
    }
    const normalized = trimmed.replace(/\/$/, "");
    return normalized.startsWith("http") ? normalized : `https://${normalized}`;
  } catch (_error) {
    return null;
  }
}

async function syncGlobalSpamList() {
  try {
    const res = await fetch("http://localhost:8000/api/spam_sync?limit=1000");
    if (!res.ok) {
      throw new Error("Failed to sync spam list");
    }
    const data = await res.json();
    const urls = Array.isArray(data?.urls) ? data.urls : [];
    await chrome.storage.local.set({
      globalSpamUrls: urls,
      globalSpamSyncAt: new Date().toISOString()
    });
  } catch (_error) {
    // Best-effort sync to avoid extension disruption.
  }
}

async function setRiskBadge(tabId, isBlacklisted) {
  if (isBlacklisted) {
    await chrome.action.setBadgeBackgroundColor({ color: "#FF0000", tabId });
    await chrome.action.setBadgeText({ text: "!", tabId });
    return;
  }

  await chrome.action.setBadgeText({ text: "", tabId });
}

async function analyzeTab(tabId, tabUrl) {
  if (!isHttpUrl(tabUrl)) {
    return;
  }

  try {
    await syncGlobalSpamList();
    let scrape = null;
    try {
      scrape = await chrome.tabs.sendMessage(tabId, { type: "GET_PAGE_SCRAPE" });
    } catch (_error) {
      // Some pages (error pages/internal) cannot be scraped; fallback to URL-only analysis.
    }

    const derived = tryExtractUrlFromGoogleSearch(tabUrl);
    const targetAnalyzeUrl = derived || scrape?.url || tabUrl;
    const analyzePayload = {
      url: targetAnalyzeUrl,
      page_content: derived ? "" : scrape?.page_content || "",
      emails: derived ? [] : Array.isArray(scrape?.emails) ? scrape.emails : []
    };

    const res = await fetch("http://localhost:8000/api/analyze_site", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(analyzePayload)
    });

    if (!res.ok) {
      throw new Error(await res.text());
    }

    const data = await res.json();
    await chrome.storage.local.set({
      latestAnalysis: {
        ...data,
        url: targetAnalyzeUrl,
        analyzed_at: new Date().toISOString()
      }
    });

    await setRiskBadge(tabId, Boolean(data?.is_blacklisted));
    if (data?.is_blacklisted && data?.requires_full_warning) {
      chrome.tabs.sendMessage(tabId, {
        type: "SHOW_SECURITY_OVERLAY",
        payload: {
          url: targetAnalyzeUrl,
          reason: data.reason || "Community-reported financial spam site."
        }
      });
    } else if (data?.is_blacklisted) {
      chrome.tabs.sendMessage(tabId, { type: "SHOW_REPORTED_WARNING", url: targetAnalyzeUrl });
    }
  } catch (_error) {
    await chrome.action.setBadgeText({ text: "", tabId });
  }
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "PAGE_SCRAPE_DATA") {
    chrome.storage.local.set({
      lastScrape: {
        ...message.payload,
        captured_at: new Date().toISOString()
      }
    });
    return;
  }

  if (message?.type === "REPORT_URL") {
    fetch("http://localhost:8000/api/report_spam", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: message.url,
        reason: message.reason || "Manual user report from extension",
        reporter_email: message.reporter_email || null,
        successful_catches: Number(message.successful_catches || 0)
      })
    })
      .then(async (res) => {
        if (!res.ok) {
          const msg = await res.text();
          throw new Error(msg || "Failed to report URL");
        }
        return res.json();
      })
      .then((data) => sendResponse({ ok: true, data }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));

    return true;
  }

  if (message?.type === "ANALYZE_SITE") {
    const payload = message.payload || {};
    fetch("http://localhost:8000/api/analyze_site", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: payload.url || "",
        page_content: payload.page_content || "",
        emails: Array.isArray(payload.emails) ? payload.emails : []
      })
    })
      .then(async (res) => {
        if (!res.ok) {
          const msg = await res.text();
          throw new Error(msg || "Analysis request failed");
        }
        return res.json();
      })
      .then(async (data) => {
        await chrome.storage.local.set({
          latestAnalysis: {
            ...data,
            url: payload.url || "",
            analyzed_at: new Date().toISOString()
          }
        });
        sendResponse({ ok: true, data });
      })
      .catch((error) => sendResponse({ ok: false, error: error.message }));

    return true;
  }
});

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create("global-spam-sync", { periodInMinutes: 1 });
  syncGlobalSpamList();
});

chrome.runtime.onStartup.addListener(() => {
  chrome.alarms.create("global-spam-sync", { periodInMinutes: 1 });
  syncGlobalSpamList();
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "global-spam-sync") {
    syncGlobalSpamList();
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && isHttpUrl(tab?.url)) {
    analyzeTab(tabId, tab.url);
  }
});
