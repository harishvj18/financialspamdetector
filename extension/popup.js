const targetUrlInput = document.getElementById("targetUrl");
const senderEmailInput = document.getElementById("senderEmail");
const riskGauge = document.getElementById("riskGauge");
const probabilityLabel = document.getElementById("probabilityLabel");
const historyCountEl = document.getElementById("historyCount");
const globalCountEl = document.getElementById("globalCount");
const patternListEl = document.getElementById("patternList");
const riskSummaryEl = document.getElementById("riskSummary");
const analyzeBtn = document.getElementById("analyzeBtn");
const reportBtn = document.getElementById("reportBtn");
const statusEl = document.getElementById("status");

let activeTabUrl = "";

function setStatus(message, isError = false) {
  statusEl.textContent = message;
  statusEl.style.color = isError ? "#f87171" : "#94a3b8";
}

function setProgress(probability) {
  const pct = Math.round(Math.max(0, Math.min(1, probability)) * 100);
  const degree = Math.round((pct / 100) * 360);
  riskGauge.style.background = `conic-gradient(#ef4444 ${degree}deg, #1f2937 ${degree}deg)`;
  probabilityLabel.textContent = `${pct}%`;
}

function applyAnalysis(analysis) {
  setProgress(analysis.probability ?? 0);
  historyCountEl.textContent = String(analysis.historical_count ?? 0);
  if (globalCountEl) {
    globalCountEl.textContent = String(analysis.global_community_reports ?? 0);
  }
  renderPatterns(analysis.detected_patterns || []);
  riskSummaryEl.textContent = analysis.risk_summary || "No AI summary available yet.";
  setStatus(analysis.is_blacklisted ? `Alert: ${analysis.reason}` : "No blacklist match detected.");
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

function runAnalysisWithPayload(targetUrl, senderEmail, pageContent, scrapedEmails) {
  const emailList = Array.isArray(scrapedEmails) ? [...scrapedEmails] : [];
  if (senderEmail && !emailList.includes(senderEmail)) {
    emailList.push(senderEmail);
  }

  chrome.runtime.sendMessage(
    {
      type: "ANALYZE_SITE",
      payload: {
        url: targetUrl,
        page_content: pageContent || "",
        emails: emailList
      }
    },
    (response) => {
      if (!response?.ok) {
        setStatus(response?.error || "Analysis failed.", true);
        return;
      }
      applyAnalysis(response.data);
      setStatus("Analysis complete.");
    }
  );
}

function renderPatterns(patterns) {
  const safePatterns = Array.isArray(patterns) ? patterns : [];
  patternListEl.innerHTML = "";
  if (safePatterns.length === 0) {
    const li = document.createElement("li");
    li.textContent = "None";
    patternListEl.appendChild(li);
    return;
  }

  safePatterns.slice(0, 8).forEach((pattern) => {
    const li = document.createElement("li");
    li.textContent = pattern;
    patternListEl.appendChild(li);
  });
}

function loadPopupState() {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const [tab] = tabs;
    if (!tab) {
      setStatus("No active tab found.", true);
      return;
    }

    activeTabUrl = tab.url || "";
    const derived = tryExtractUrlFromGoogleSearch(activeTabUrl);
    targetUrlInput.value = derived || activeTabUrl || "";

    chrome.storage.local.get(["latestAnalysis"], (stored) => {
      const analysis = stored?.latestAnalysis;
      const matchUrl = derived || activeTabUrl;
      if (!analysis || analysis.url !== matchUrl) {
        setProgress(0);
        historyCountEl.textContent = "0";
        if (globalCountEl) {
          globalCountEl.textContent = "0";
        }
        renderPatterns([]);
        riskSummaryEl.textContent = "No AI summary available yet.";
        setStatus(derived ? "Domain from search detected — click Analyze to score this URL." : "Page is being analyzed automatically.");
        return;
      }

      applyAnalysis(analysis);
    });
  });
}

analyzeBtn.addEventListener("click", () => {
  const targetUrl = (targetUrlInput.value || activeTabUrl || "").trim();
  const senderEmail = (senderEmailInput.value || "").trim();

  if (!targetUrl) {
    setStatus("Target URL is required.", true);
    return;
  }

  setStatus("Analyzing current page...");
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const [tab] = tabs;
    if (!tab?.id) {
      setStatus("No active tab found.", true);
      return;
    }

    chrome.tabs.sendMessage(tab.id, { type: "GET_PAGE_SCRAPE" }, (scrape) => {
      if (chrome.runtime.lastError || !scrape) {
        // Fallback to URL-only scoring when page content is inaccessible.
        runAnalysisWithPayload(targetUrl, senderEmail, "", []);
        return;
      }
      runAnalysisWithPayload(targetUrl, senderEmail, scrape.page_content || "", scrape.emails || []);
    });
  });
});

reportBtn.addEventListener("click", () => {
  const targetUrl = (targetUrlInput.value || activeTabUrl || "").trim();
  if (!targetUrl || targetUrl.startsWith("chrome://")) {
    setStatus("Cannot report this type of page.", true);
    return;
  }

  setStatus("Submitting fraud report...");
  chrome.runtime.sendMessage(
    {
      type: "REPORT_URL",
      url: targetUrl,
      reason: "User clicked REPORT AS FRAUD",
      reporter_email: senderEmailInput.value.trim() || null,
      successful_catches: 0
    },
    (response) => {
      if (!response?.ok) {
        setStatus(response?.error || "Failed to report page.", true);
        return;
      }
      const mode = response?.data?.record?.storage_mode ? ` (${response.data.record.storage_mode})` : "";
      setStatus(`Successfully Reported${mode}`);
    }
  );
});

loadPopupState();
