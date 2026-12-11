const WARNING_BANNER_ID = "financial-spam-reported-banner";
const SECURITY_OVERLAY_ID = "financial-spam-security-overlay";

function getVisiblePageText(maxLength = 6000) {
  const bodyText = document.body ? document.body.innerText || "" : "";
  return bodyText.replace(/\s+/g, " ").trim().slice(0, maxLength);
}

function extractEmails(text) {
  const regex = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
  const matches = text.match(regex) || [];
  return Array.from(new Set(matches)).slice(0, 20);
}

function scrapePayload() {
  const pageText = getVisiblePageText();
  return {
    url: window.location.href,
    page_content: pageText,
    emails: extractEmails(pageText)
  };
}

function sendInitialPageData() {
  chrome.runtime.sendMessage({
    type: "PAGE_SCRAPE_DATA",
    payload: scrapePayload()
  });
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", sendInitialPageData, { once: true });
} else {
  sendInitialPageData();
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "GET_PAGE_SCRAPE") {
    sendResponse(scrapePayload());
  }

  if (message?.type === "SHOW_REPORTED_WARNING") {
    let banner = document.getElementById(WARNING_BANNER_ID);
    if (!banner) {
      banner = document.createElement("div");
      banner.id = WARNING_BANNER_ID;
      banner.style.position = "fixed";
      banner.style.top = "0";
      banner.style.left = "0";
      banner.style.width = "100%";
      banner.style.zIndex = "2147483647";
      banner.style.background = "#b91c1c";
      banner.style.color = "#ffffff";
      banner.style.padding = "12px 16px";
      banner.style.fontSize = "14px";
      banner.style.fontWeight = "700";
      banner.style.textAlign = "center";
      banner.style.boxShadow = "0 2px 8px rgba(0, 0, 0, 0.2)";
      document.body.appendChild(banner);
    }

    banner.textContent = "Warning: This URL has been reported as potential financial spam.";
  }

  if (message?.type === "SHOW_SECURITY_OVERLAY") {
    const existing = document.getElementById(SECURITY_OVERLAY_ID);
    if (existing) {
      return;
    }

    const overlay = document.createElement("div");
    overlay.id = SECURITY_OVERLAY_ID;
    overlay.style.position = "fixed";
    overlay.style.top = "0";
    overlay.style.left = "0";
    overlay.style.width = "100%";
    overlay.style.height = "100%";
    overlay.style.zIndex = "2147483647";
    overlay.style.background = "rgba(127, 29, 29, 0.92)";
    overlay.style.display = "flex";
    overlay.style.alignItems = "center";
    overlay.style.justifyContent = "center";
    overlay.style.padding = "24px";
    overlay.style.boxSizing = "border-box";

    const panel = document.createElement("div");
    panel.style.maxWidth = "680px";
    panel.style.width = "100%";
    panel.style.background = "#111827";
    panel.style.border = "2px solid #ef4444";
    panel.style.borderRadius = "14px";
    panel.style.padding = "24px";
    panel.style.color = "#ffffff";
    panel.style.fontFamily = "Arial, sans-serif";
    panel.style.boxShadow = "0 12px 32px rgba(0, 0, 0, 0.45)";

    const title = document.createElement("h2");
    title.textContent = "⚠️ SECURITY WARNING";
    title.style.margin = "0 0 10px";
    title.style.color = "#fca5a5";
    title.style.fontSize = "28px";

    const description = document.createElement("p");
    description.textContent =
      "This site was reported as Financial Spam by the community.";
    description.style.margin = "0 0 8px";
    description.style.fontSize = "18px";

    const reason = document.createElement("p");
    reason.textContent = `Reason: ${message?.payload?.reason || "High-confidence community reports."}`;
    reason.style.margin = "0 0 18px";
    reason.style.color = "#fecaca";
    reason.style.fontSize = "15px";

    const actionRow = document.createElement("div");
    actionRow.style.display = "flex";
    actionRow.style.gap = "12px";

    const proceedBtn = document.createElement("button");
    proceedBtn.textContent = "Proceed anyway";
    proceedBtn.style.border = "none";
    proceedBtn.style.borderRadius = "10px";
    proceedBtn.style.padding = "10px 14px";
    proceedBtn.style.background = "#374151";
    proceedBtn.style.color = "#ffffff";
    proceedBtn.style.fontWeight = "700";
    proceedBtn.style.cursor = "pointer";

    const exitBtn = document.createElement("button");
    exitBtn.textContent = "Get me out of here";
    exitBtn.style.border = "none";
    exitBtn.style.borderRadius = "10px";
    exitBtn.style.padding = "10px 14px";
    exitBtn.style.background = "#dc2626";
    exitBtn.style.color = "#ffffff";
    exitBtn.style.fontWeight = "700";
    exitBtn.style.cursor = "pointer";

    proceedBtn.addEventListener("click", () => {
      overlay.remove();
    });

    exitBtn.addEventListener("click", () => {
      if (window.history.length > 1) {
        window.history.back();
      } else {
        window.location.href = "about:blank";
      }
    });

    actionRow.appendChild(proceedBtn);
    actionRow.appendChild(exitBtn);

    panel.appendChild(title);
    panel.appendChild(description);
    panel.appendChild(reason);
    panel.appendChild(actionRow);
    overlay.appendChild(panel);
    document.documentElement.appendChild(overlay);
  }
});
