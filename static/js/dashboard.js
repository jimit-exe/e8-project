/* E8 Audit — Chart.js helpers & dashboard interactions */

const COLOURS = {
  good:    "#22c55e",
  warning: "#f59e0b",
  bad:     "#ef4444",
  accent:  "#3b82f6",
  muted:   "#94a3b8",
};

const SEV_COLOURS = {
  CRITICAL: "#ef4444",
  HIGH:     "#f97316",
  MEDIUM:   "#f59e0b",
  LOW:      "#22c55e",
  NONE:     "#64748b",
};

const ML_COLOURS = ["#ef4444", "#f59e0b", "#3b82f6", "#22c55e"]; // ML0-3

function gridColour() {
  return getComputedStyle(document.documentElement)
    .getPropertyValue("--border").trim() || "#334155";
}
function textColour() {
  return getComputedStyle(document.documentElement)
    .getPropertyValue("--text").trim() || "#f1f5f9";
}
function mutedColour() {
  return getComputedStyle(document.documentElement)
    .getPropertyValue("--muted").trim() || "#94a3b8";
}

Chart.defaults.color = "#94a3b8";
Chart.defaults.borderColor = gridColour();
Chart.defaults.font.family = "Segoe UI, system-ui, sans-serif";

/* ===== Theme toggle ===== */
function toggleTheme() {
  const root = document.documentElement;
  const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
  root.setAttribute("data-theme", next);
  try { localStorage.setItem("e8-theme", next); } catch (e) {}
  // Persist to the server so reports & reloads match
  fetch("/settings/theme", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ theme: next }),
  }).catch(() => {});
}

/* ===== Mobile sidebar ===== */
function toggleMenu() {
  document.getElementById("sidebar").classList.toggle("mobile-open");
  document.getElementById("scrim").classList.toggle("show");
}

/* ===== Toasts ===== */
function toast(message, type = "success", ttl = 3500) {
  const wrap = document.getElementById("toastWrap");
  if (!wrap) return;
  const el = document.createElement("div");
  el.className = "toast " + type;
  el.textContent = message;
  wrap.appendChild(el);
  setTimeout(() => { el.style.opacity = "0"; setTimeout(() => el.remove(), 250); }, ttl);
}

// Auto-dismiss server flash toasts
document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-autoflash] .toast").forEach((el) => {
    setTimeout(() => { el.style.opacity = "0"; setTimeout(() => el.remove(), 250); }, 3800);
  });
});

/** Maturity-level radar chart (0-3 scale) for the dashboard */
function initMaturityRadar(labels, mlScores) {
  const ctx = document.getElementById("radarChart");
  if (!ctx) return;

  const pointColours = mlScores.map(s => ML_COLOURS[s] || COLOURS.muted);

  new Chart(ctx, {
    type: "radar",
    data: {
      labels,
      datasets: [{
        label: "Maturity Level",
        data: mlScores,
        backgroundColor: "rgba(59,130,246,0.15)",
        borderColor: COLOURS.accent,
        pointBackgroundColor: pointColours,
        pointBorderColor: pointColours,
        pointRadius: 6,
      }],
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      scales: {
        r: {
          min: 0, max: 3,
          ticks: {
            stepSize: 1, color: mutedColour(), backdropColor: "transparent",
            callback: v => "ML" + v,
          },
          grid: { color: gridColour() },
          angleLines: { color: gridColour() },
          pointLabels: { color: textColour(), font: { size: 11 } },
        },
      },
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: {
            label: ctx => `Maturity Level ${ctx.raw}`,
          },
        },
      },
    },
  });
}

/** Legacy radar chart for module scores (percentage) */
function initRadar(labels, scores) {
  const ctx = document.getElementById("radarChart");
  if (!ctx) return;

  const border = scores.map(s =>
    s >= 80 ? COLOURS.good : s >= 50 ? COLOURS.warning : COLOURS.bad
  );

  new Chart(ctx, {
    type: "radar",
    data: {
      labels,
      datasets: [{
        label: "Score (%)",
        data: scores,
        backgroundColor: "rgba(59,130,246,0.15)",
        borderColor: COLOURS.accent,
        pointBackgroundColor: border,
        pointBorderColor: border,
        pointRadius: 5,
      }],
    },
    options: {
      scales: {
        r: {
          min: 0, max: 100,
          ticks: { stepSize: 20, color: "#94a3b8" },
          grid: { color: "#334155" },
          angleLines: { color: "#334155" },
          pointLabels: { color: "#f1f5f9", font: { size: 12 } },
        },
      },
      plugins: { legend: { display: false } },
    },
  });
}

/** Doughnut chart for patch severity breakdown */
function initPatchDonut(severityCounts) {
  const ctx = document.getElementById("patchDonut");
  if (!ctx) return;

  const keys   = Object.keys(severityCounts).filter(k => severityCounts[k] > 0);
  const values = keys.map(k => severityCounts[k]);
  const bgColours = keys.map(k => SEV_COLOURS[k] || COLOURS.muted);

  if (values.length === 0) {
    ctx.parentElement.innerHTML += '<p class="text-muted" style="text-align:center;margin-top:2rem;">No unpatched application vulnerabilities 🎉</p>';
    return;
  }

  new Chart(ctx, {
    type: "doughnut",
    data: {
      labels: keys,
      datasets: [{
        data: values,
        backgroundColor: bgColours,
        borderColor: getComputedStyle(document.documentElement).getPropertyValue("--surface").trim(),
        borderWidth: 3,
      }],
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      cutout: "62%",
      plugins: {
        legend: {
          position: "right",
          labels: { color: textColour(), padding: 12, font: { size: 12 } },
        },
      },
    },
  });
}

/** Horizontal bar chart for severity on the patch detail page */
function initSeverityBar(severityCounts) {
  const ctx = document.getElementById("sevChart");
  if (!ctx) return;

  const keys   = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"];
  const values = keys.map(k => severityCounts[k] || 0);
  const bgColours = keys.map(k => SEV_COLOURS[k]);

  new Chart(ctx, {
    type: "bar",
    data: {
      labels: keys,
      datasets: [{
        label: "Unpatched packages",
        data: values,
        backgroundColor: bgColours,
        borderRadius: 4,
      }],
    },
    options: {
      indexAxis: "y",
      scales: {
        x: { ticks: { stepSize: 1 }, grid: { color: "#334155" } },
        y: { grid: { display: false } },
      },
      plugins: { legend: { display: false } },
    },
  });
}

/** Maturity + score trend over time (dual axis line chart) */
function initTrendChart(points) {
  const ctx = document.getElementById("trendChart");
  if (!ctx) return;
  if (!points || points.length === 0) {
    ctx.parentElement.innerHTML +=
      '<p class="text-muted" style="text-align:center;margin-top:1.5rem;">Run a few scans to see trends over time.</p>';
    return;
  }

  const labels = points.map(p => (p.timestamp || "").slice(5, 16).replace("T", " "));
  new Chart(ctx, {
    data: {
      labels,
      datasets: [
        {
          type: "line", label: "Compliance %", yAxisID: "y",
          data: points.map(p => p.overall_score),
          borderColor: COLOURS.accent, backgroundColor: "rgba(59,130,246,0.12)",
          fill: true, tension: 0.3, pointRadius: 3,
        },
        {
          type: "line", label: "Maturity (ML)", yAxisID: "y1",
          data: points.map(p => p.overall_maturity),
          borderColor: COLOURS.good, backgroundColor: "transparent",
          stepped: true, pointRadius: 3, borderDash: [5, 4],
        },
      ],
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      interaction: { mode: "index", intersect: false },
      scales: {
        y:  { position: "left", min: 0, max: 100, title: { display: true, text: "%" },
              grid: { color: gridColour() } },
        y1: { position: "right", min: 0, max: 3, ticks: { stepSize: 1, callback: v => "ML" + v },
              grid: { drawOnChartArea: false } },
        x:  { grid: { color: gridColour() } },
      },
      plugins: { legend: { position: "top" } },
    },
  });
}

/* ===== Run Scan button (async job + live progress, non-blocking) ===== */
async function runScan() {
  const btn = document.getElementById("btnRunScan");
  if (!btn) return;

  const original = btn.textContent;
  btn.disabled = true;
  btn.textContent = "Scanning…";
  toast("Running Essential Eight assessment…", "success", 2500);

  try {
    const jobId = await startJob("/api/jobs/scan");
    await pollJob(jobId, (job) => {
      const p = job.progress || {};
      const label = p.message || "Scanning…";
      btn.textContent = p.total ? `${label} (${p.done}/${p.total})` : label;
    });
    toast("Scan complete", "success");
    setTimeout(() => window.location.reload(), 600);
  } catch (err) {
    toast("Scan failed: " + err.message, "error");
    btn.disabled = false;
    btn.textContent = original;
  }
}

/* ===== Remediation accordion ===== */
function toggleRem(id) {
  const el = document.getElementById("rem-" + id);
  if (el) el.classList.toggle("open-detail");
}

/* ===== Findings table sorting ===== */
const SEV_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, NONE: 4, UNKNOWN: 5 };
let sortDir = {};

function sortTable(colIndex) {
  const table = document.getElementById("findingsTable");
  if (!table) return;

  const tbody = table.tBodies[0];
  const rows = Array.from(tbody.rows);
  const dir = sortDir[colIndex] === "asc" ? "desc" : "asc";
  sortDir[colIndex] = dir;

  rows.sort((a, b) => {
    let va = a.cells[colIndex].textContent.trim();
    let vb = b.cells[colIndex].textContent.trim();

    // Severity column — sort by severity order
    if (colIndex === 0) {
      va = SEV_ORDER[va] !== undefined ? SEV_ORDER[va] : 99;
      vb = SEV_ORDER[vb] !== undefined ? SEV_ORDER[vb] : 99;
    }

    if (typeof va === "number") {
      return dir === "asc" ? va - vb : vb - va;
    }
    return dir === "asc" ? va.localeCompare(vb) : vb.localeCompare(va);
  });

  rows.forEach(r => tbody.appendChild(r));
}
