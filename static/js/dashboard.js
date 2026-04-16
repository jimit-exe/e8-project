/* E8 Audit — Chart.js helpers & dashboard interactions */

const COLOURS = {
  good:    "#16a34a",
  warning: "#d97706",
  bad:     "#dc2626",
  accent:  "#3b82f6",
  muted:   "#94a3b8",
};

const SEV_COLOURS = {
  CRITICAL: "#dc2626",
  HIGH:     "#ea580c",
  MEDIUM:   "#d97706",
  LOW:      "#65a30d",
  NONE:     "#64748b",
};

const ML_COLOURS = ["#dc2626", "#d97706", "#3b82f6", "#16a34a"]; // ML0-3

Chart.defaults.color = "#94a3b8";
Chart.defaults.borderColor = "#334155";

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
      scales: {
        r: {
          min: 0, max: 3,
          ticks: {
            stepSize: 1,
            color: "#94a3b8",
            callback: v => "ML" + v,
          },
          grid: { color: "#334155" },
          angleLines: { color: "#334155" },
          pointLabels: { color: "#f1f5f9", font: { size: 12 } },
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
    ctx.parentElement.innerHTML += '<p style="color:#94a3b8;text-align:center;margin-top:2rem;">No unpatched vulnerabilities</p>';
    return;
  }

  new Chart(ctx, {
    type: "doughnut",
    data: {
      labels: keys,
      datasets: [{
        data: values,
        backgroundColor: bgColours,
        borderColor: "#1e293b",
        borderWidth: 3,
      }],
    },
    options: {
      cutout: "65%",
      plugins: {
        legend: {
          position: "right",
          labels: { color: "#f1f5f9", padding: 12, font: { size: 12 } },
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

/* ===== Run Scan button ===== */
function runScan() {
  const btn = document.getElementById("btnRunScan");
  if (!btn) return;

  btn.disabled = true;
  btn.textContent = "Scanning...";

  fetch("/api/scan", { method: "POST" })
    .then(resp => {
      if (!resp.ok) throw new Error("Scan failed");
      return resp.json();
    })
    .then(() => {
      // Reload to show new results
      window.location.reload();
    })
    .catch(err => {
      alert("Scan failed: " + err.message);
      btn.disabled = false;
      btn.textContent = "Run Scan";
    });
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
