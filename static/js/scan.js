/* E8 Audit — async scan helpers + Vue module page controller.
 *
 * Slow assessments (Patch Applications hits the NVD API) run as background jobs
 * on the server. This module starts a job, polls its progress, and renders the
 * result — so the UI shows a live progress bar instead of freezing.
 */

/* ===== Job helpers (shared with the dashboard "Run Scan" button) ===== */

async function startJob(url) {
  const resp = await fetch(url, { method: "POST" });
  if (!resp.ok) throw new Error("Could not start the scan");
  const data = await resp.json();
  return data.job_id;
}

/** Poll a job until it finishes. onProgress(job) is called on every tick. */
async function pollJob(jobId, onProgress, interval = 1000) {
  // eslint-disable-next-line no-constant-condition
  while (true) {
    const resp = await fetch(`/api/jobs/${jobId}`);
    if (!resp.ok) throw new Error("Lost track of the scan job");
    const job = await resp.json();
    if (typeof onProgress === "function") onProgress(job);
    if (job.status === "done") return job;
    if (job.status === "error") throw new Error(job.error || "Scan failed");
    await new Promise((r) => setTimeout(r, interval));
  }
}

/** Set innerHTML AND execute any <script> tags it contains (innerHTML won't). */
function injectHTML(container, html) {
  container.innerHTML = html;
  container.querySelectorAll("script").forEach((old) => {
    const fresh = document.createElement("script");
    for (const attr of old.attributes) fresh.setAttribute(attr.name, attr.value);
    fresh.textContent = old.textContent;
    old.replaceWith(fresh);
  });
}

/* ===== Vue controller for the module detail page ===== */

function initModuleApp() {
  const mount = document.getElementById("moduleApp");
  if (!mount || !window.Vue) return;

  const moduleName = mount.dataset.module;

  window.Vue.createApp({
    delimiters: ["[[", "]]"], // avoid clashing with Jinja's {{ }}
    data() {
      return { status: "starting", message: "", done: 0, total: 0, error: "" };
    },
    computed: {
      pct() {
        return this.total ? Math.round((this.done / this.total) * 100) : 0;
      },
    },
    mounted() {
      this.run();
    },
    methods: {
      async run() {
        this.status = "running";
        this.message = "";
        this.done = 0;
        this.total = 0;
        this.error = "";
        try {
          const jobId = await startJob(`/api/jobs/module/${moduleName}`);
          await pollJob(jobId, (job) => {
            const p = job.progress || {};
            this.message = p.message || "";
            this.done = p.done || 0;
            this.total = p.total || 0;
          });
          const resp = await fetch(`/module/${moduleName}/fragment?job=${jobId}`);
          if (!resp.ok) throw new Error("Could not render the results");
          injectHTML(this.$refs.slot, await resp.text());
          this.status = "done";
        } catch (e) {
          this.error = e.message || String(e);
          this.status = "error";
        }
      },
      retry() {
        this.run();
      },
    },
  }).mount("#moduleApp");
}

document.addEventListener("DOMContentLoaded", initModuleApp);
