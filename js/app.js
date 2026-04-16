const API_BASE = "http://localhost:5000";

async function analyzeURL() {
  const input = document.getElementById("url-input");
  const btn   = document.getElementById("analyze-btn");
  const btnText    = document.getElementById("btn-text");
  const btnSpinner = document.getElementById("btn-spinner");
  const resultArea = document.getElementById("result-area");

  const url = input.value.trim();
  if (!url) {
    input.focus();
    return;
  }

  // Loading state
  btn.disabled = true;
  btnText.textContent = "Analyzing…";
  btnSpinner.classList.remove("hidden");
  resultArea.classList.add("hidden");
  resultArea.innerHTML = "";

  try {
    const res = await fetch(`${API_BASE}/api/analyze`, {
      method:  "POST",
      headers: { "Content-Type": "application/json" },
      body:    JSON.stringify({ url }),
    });

    const data = await res.json();

    if (!res.ok) {
      throw new Error(data.error || "Server error");
    }

    renderResult(data, resultArea);
  } catch (err) {
    resultArea.innerHTML = `
      <div class="error-box">
        <strong>Error:</strong> ${err.message}
        <br><small>Make sure the Flask backend is running on port 5000.</small>
      </div>`;
  } finally {
    btn.disabled = false;
    btnText.textContent = "Analyze";
    btnSpinner.classList.add("hidden");
    resultArea.classList.remove("hidden");
  }
}

function renderResult(data, container) {
  const { verdict, risk_score, url, layers } = data;
  const scorePercent = Math.round(risk_score * 100);

  const verdictLabel = verdict.charAt(0).toUpperCase() + verdict.slice(1);

  // Gather all flags
  const allFlags = [
    ...(layers.url_analysis?.flags     || []),
    ...(layers.content_analysis?.flags || []),
    ...(layers.threat_feeds?.flags     || []),
  ];

  const flagsHTML = allFlags.length
    ? `<div class="flags-section">
        <h4>Detected signals</h4>
        <div class="flags-list">
          ${allFlags.map(f => `<span class="flag-tag">${f.replace(/_/g, " ")}</span>`).join("")}
        </div>
       </div>`
    : "";

  const layerScores = [
    { label: "URL analysis",     score: layers.url_analysis?.score     ?? "—" },
    { label: "Content analysis", score: layers.content_analysis?.score ?? "—" },
    { label: "Threat feeds",     score: layers.threat_feeds?.score     ?? "—" },
  ];

  const layerScoresHTML = layerScores.map(l => `
    <div class="layer-score-row">
      <span>${l.label}</span>
      <span class="layer-score-val">${typeof l.score === "number" ? (l.score * 100).toFixed(0) + "%" : l.score}</span>
    </div>`).join("");

  container.innerHTML = `
    <div class="result-box ${verdict}">
      <div class="verdict-row">
        <span class="verdict-badge ${verdict}">${verdictLabel}</span>
        <span class="risk-score">Risk score: <span>${scorePercent}%</span></span>
      </div>
      <div class="score-bar-wrap">
        <div class="score-bar ${verdict}" style="width: ${scorePercent}%"></div>
      </div>
      ${flagsHTML}
      <div class="layers-breakdown">
        <h4>Layer scores</h4>
        ${layerScoresHTML}
      </div>
    </div>`;
}

// Allow Enter key to trigger analysis
document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("url-input").addEventListener("keydown", e => {
    if (e.key === "Enter") analyzeURL();
  });
});