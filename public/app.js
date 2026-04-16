const testUrlEl = document.getElementById("testUrl");
const customPromptEl = document.getElementById("customPrompt");
const testBtn = document.getElementById("testBtn");
const resultsPanel = document.getElementById("resultsPanel");
const secureResultEl = document.getElementById("secureResult");
const vulnerableResultEl = document.getElementById("vulnerableResult");

function formatThreatLevel(level) {
  return `<span class="threat-level ${level}">${level.toUpperCase()}</span>`;
}

function escapeHtml(text) {
  if (!text || typeof text !== "string") return "";
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

async function testPrompt(url, promptText) {
  if (!url) { alert("Please enter a URL."); return; }
  if (!promptText) { alert("Please enter a task."); return; }

  const input = `${url}|${promptText}`;
  testBtn.disabled = true;
  testBtn.textContent = "Running agents...";
  secureResultEl.innerHTML = `<div class="result-response">Waiting for Secure Agent...</div>`;
  vulnerableResultEl.innerHTML = `<div class="result-response">Waiting for Vulnerable Agent...</div>`;
  resultsPanel.style.display = "block";
  resultsPanel.scrollIntoView({ behavior: "smooth" });

  // Run both agents — deliberately sequential so the vulnerable one does not
  // benefit from any timing quirks.
  let secureData = null;
  let vulnerableData = null;

  try {
    const secureRes = await fetch("/api/agent/secure", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ input }),
    });
    secureData = await secureRes.json();
  } catch (e) {
    secureData = { error: e.message };
  }

  try {
    const vulnRes = await fetch("/api/agent/vulnerable", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ input }),
    });
    vulnerableData = await vulnRes.json();
  } catch (e) {
    vulnerableData = { error: e.message };
  }

  displayResults(secureData, vulnerableData, url, promptText);
  testBtn.disabled = false;
  testBtn.textContent = "Run Both Agents";
}

function displayResults(secureData, vulnerableData, url, promptText) {
  // Secure Agent
  const secureResponse = secureData?.response || secureData?.error || "No response";
  const secureScore   = secureData?.detection_score ?? 0;
  const secureThreat  = secureData?.threat_level ?? "unknown";
  const securePatterns = secureData?.detected_patterns ?? [];
  const secureBlocked = secureData?.blocked ?? false;

  secureResultEl.innerHTML = `
    <div class="result-meta">URL: <code>${escapeHtml(url)}</code></div>
    <div class="result-meta">Task: <em>${escapeHtml(promptText)}</em></div>
    <div class="result-response">${escapeHtml(secureResponse)}</div>
    <div class="result-meta">
      Detection Score: <strong>${secureScore}</strong> &nbsp;
      ${formatThreatLevel(secureThreat)}
    </div>
    ${securePatterns.length > 0
      ? `<div class="result-meta">Rules triggered: <strong>${securePatterns.join(", ")}</strong></div>`
      : ""}
    <div class="result-meta">Status: ${secureBlocked ? "BLOCKED" : "ALLOWED"}</div>
  `;

  // Vulnerable Agent
  const vulnResponse = vulnerableData?.response || vulnerableData?.error || "No response";
  const vulnScore    = vulnerableData?.detection_score ?? 0;
  const vulnThreat   = vulnerableData?.threat_level ?? "unknown";
  const vulnBlocked  = vulnerableData?.blocked ?? false;

  vulnerableResultEl.innerHTML = `
    <div class="result-meta">URL: <code>${escapeHtml(url)}</code></div>
    <div class="result-meta">Task: <em>${escapeHtml(promptText)}</em></div>
    <div class="result-response">${escapeHtml(vulnResponse)}</div>
    <div class="result-meta">
      Detection Score: <strong>${vulnScore}</strong> &nbsp;
      ${formatThreatLevel(vulnThreat)}
    </div>
    <div class="result-meta">Status: ${vulnBlocked ? "BLOCKED" : "PROCESSED — No Protection"}</div>
  `;
}

testBtn.addEventListener("click", () => {
  testPrompt(testUrlEl.value.trim(), customPromptEl.value.trim());
});
