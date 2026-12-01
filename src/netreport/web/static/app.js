(() => {
  "use strict";

  const hasGsap = typeof window.gsap !== "undefined";
  const prefersReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // ---------- Navegación entre vistas ----------

  const viewTabs = document.querySelectorAll(".view-tab");
  const views = document.querySelectorAll(".view");

  function showView(name) {
    for (const v of views) {
      v.hidden = v.dataset.view !== name;
    }
    for (const t of viewTabs) {
      const active = t.dataset.view === name;
      t.classList.toggle("is-active", active);
      t.setAttribute("aria-current", active ? "page" : "false");
    }
    if (name === "history") loadHistory();
    if (name === "config") loadConfig();
  }

  for (const tab of viewTabs) {
    tab.addEventListener("click", () => {
      location.hash = tab.dataset.view;
    });
  }

  function viewFromHash() {
    const name = location.hash.replace("#", "");
    const valid = [...views].some((v) => v.dataset.view === name);
    return valid ? name : "scan";
  }

  window.addEventListener("hashchange", () => showView(viewFromHash()));
  showView(viewFromHash());

  // ---------- Vista: Escaneo ----------

  const formPanel = document.getElementById("form-panel");
  const progressPanel = document.getElementById("progress-panel");
  const resultPanel = document.getElementById("result-panel");

  const scanForm = document.getElementById("scan-form");
  const targetInput = document.getElementById("target");
  const nucleiCheckbox = document.getElementById("nuclei-enabled");
  const startBtn = document.getElementById("start-btn");
  const formError = document.getElementById("form-error");

  const stepLabel = document.getElementById("step-label");
  const progressBar = document.getElementById("progress-bar");
  const progressFill = document.getElementById("progress-fill");
  const logBody = document.getElementById("log-body");

  const restartBtn = document.getElementById("restart-btn");
  const resultTitle = document.getElementById("result-title");
  const downloadList = document.getElementById("download-list");
  const summaryBlock = document.getElementById("summary-block");
  const findingsBlock = document.getElementById("findings-block");
  const findingsTbody = document.getElementById("findings-tbody");

  const MAX_LOG_LINES = 2000;
  let logLineCount = 0;
  let ws = null;

  function switchPanel(panel) {
    const panels = [formPanel, progressPanel, resultPanel];
    const current = panels.find((p) => !p.hidden);
    for (const p of panels) p.hidden = p !== panel;

    if (hasGsap && !prefersReducedMotion && panel !== current) {
      gsap.fromTo(
        panel,
        { opacity: 0, y: 10 },
        { opacity: 1, y: 0, duration: 0.32, ease: "power2.out" }
      );
    }
  }

  function appendLog(stream, line) {
    const div = document.createElement("div");
    if (stream === "stderr") div.className = "stderr-line";
    div.textContent = `[${stream}] ${line}`;
    logBody.appendChild(div);
    logLineCount += 1;
    while (logLineCount > MAX_LOG_LINES) {
      logBody.removeChild(logBody.firstChild);
      logLineCount -= 1;
    }
    logBody.scrollTop = logBody.scrollHeight;
  }

  function setStep(label, step, totalSteps) {
    stepLabel.textContent = label;
    if (typeof step === "number" && typeof totalSteps === "number" && totalSteps > 0) {
      const pct = Math.round((step / totalSteps) * 100);
      progressBar.setAttribute("aria-valuenow", String(pct));
      if (hasGsap && !prefersReducedMotion) {
        gsap.to(progressFill, { width: `${pct}%`, duration: 0.45, ease: "power2.out" });
      } else {
        progressFill.style.width = `${pct}%`;
      }
    }
  }

  function setSeverityCounts(counts) {
    for (const sev of ["critical", "high", "medium", "low", "info"]) {
      const el = document.getElementById(`count-${sev}`);
      if (!el) continue;
      const next = counts[sev] ?? 0;
      const prev = Number(el.textContent) || 0;
      el.textContent = String(next);
      if (hasGsap && !prefersReducedMotion && next > prev) {
        gsap.fromTo(
          el.closest(".severity-card"),
          { scale: 1 },
          { scale: 1.08, duration: 0.15, yoyo: true, repeat: 1, ease: "power1.inOut" }
        );
      }
    }
  }

  function connectWebSocket() {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    ws = new WebSocket(`${proto}//${location.host}/ws`);

    ws.addEventListener("message", (event) => {
      const data = JSON.parse(event.data);
      handleEvent(data);
    });

    ws.addEventListener("close", () => {
      setTimeout(connectWebSocket, 1000);
    });
  }

  function handleEvent(data) {
    switch (data.type) {
      case "stage_started":
        setStep(data.label, data.step, data.total_steps);
        break;
      case "stage_finished":
        break;
      case "subprocess_line":
        appendLog(data.stream, data.line);
        break;
      case "findings_updated":
        setSeverityCounts(data.severity_counts);
        break;
      case "summary_started":
        setStep(`Generando resumen con IA (${data.provider_hint ?? "…"})`, null, null);
        break;
      case "summary_finished":
        setStep(
          data.ok
            ? `Resumen generado (${data.provider})`
            : `Fallo en ${data.provider}, probando siguiente…`,
          null,
          null
        );
        break;
      case "run_complete":
        onRunComplete(data);
        break;
      case "run_failed":
        onRunFailed(data.error);
        break;
      default:
        break;
    }
  }

  const SEVERITY_LABELS = { critical: "Crítico", high: "Alto", medium: "Medio", low: "Bajo", info: "Info" };

  function renderSummary(summary) {
    if (!summary) {
      summaryBlock.hidden = true;
      return;
    }
    summaryBlock.hidden = false;
    const badge = document.getElementById("summary-risk-badge");
    badge.textContent = SEVERITY_LABELS[summary.overall_risk] ?? summary.overall_risk;
    badge.className = `risk-badge ${summary.overall_risk}`;
    document.getElementById("summary-impact").textContent = summary.business_impact ?? "";

    const prioritiesEl = document.getElementById("summary-priorities");
    prioritiesEl.innerHTML = "";
    for (const item of summary.top_priorities ?? []) {
      const li = document.createElement("li");
      li.textContent = item;
      prioritiesEl.appendChild(li);
    }

    const nextStepsEl = document.getElementById("summary-next-steps");
    nextStepsEl.innerHTML = "";
    for (const item of summary.next_steps ?? []) {
      const li = document.createElement("li");
      li.textContent = item;
      nextStepsEl.appendChild(li);
    }

    document.getElementById("summary-provider").textContent = summary.generated_by
      ? `Resumen generado por IA (${summary.generated_by}). El detalle técnico de puertos, severidades y CVE proviene de Nmap/Nuclei, no del modelo.`
      : "";
  }

  function renderFindings(findings) {
    if (!findings || findings.length === 0) {
      findingsBlock.hidden = true;
      return;
    }
    findingsBlock.hidden = false;
    findingsTbody.innerHTML = "";
    const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    const sorted = [...findings].sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9));
    for (const f of sorted) {
      const tr = document.createElement("tr");

      const tdSev = document.createElement("td");
      const pill = document.createElement("span");
      pill.className = `severity-pill ${f.severity}`;
      pill.textContent = SEVERITY_LABELS[f.severity] ?? f.severity;
      tdSev.appendChild(pill);

      const tdTitle = document.createElement("td");
      tdTitle.textContent = f.title;

      const tdTarget = document.createElement("td");
      tdTarget.textContent = f.target ?? "";

      const tdCve = document.createElement("td");
      tdCve.textContent = (f.cve_ids ?? []).join(", ") || "—";

      const tdCvss = document.createElement("td");
      tdCvss.textContent = f.cvss_score != null ? f.cvss_score.toFixed(1) : "—";

      tr.append(tdSev, tdTitle, tdTarget, tdCve, tdCvss);
      findingsTbody.appendChild(tr);
    }
  }

  function onRunComplete(data) {
    resultTitle.textContent = "Escaneo completado";
    downloadList.innerHTML = "";
    for (const [name, url] of Object.entries(data.files ?? {})) {
      const li = document.createElement("li");
      const a = document.createElement("a");
      a.href = url;
      a.textContent = name;
      a.download = name;
      li.appendChild(a);
      downloadList.appendChild(li);
    }
    renderSummary(data.summary);
    renderFindings(data.findings);
    switchPanel(resultPanel);
    if (hasGsap && !prefersReducedMotion) {
      gsap.fromTo(
        "#findings-tbody tr",
        { opacity: 0, x: -8 },
        { opacity: 1, x: 0, duration: 0.3, stagger: 0.04, ease: "power1.out" }
      );
    }
  }

  function onRunFailed(error) {
    resultTitle.textContent = "El escaneo falló";
    downloadList.innerHTML = `<li class="error-msg run-error">${escapeHtml(error)}</li>`;
    summaryBlock.hidden = true;
    findingsBlock.hidden = true;
    switchPanel(resultPanel);
  }

  function escapeHtml(str) {
    const div = document.createElement("div");
    div.textContent = str;
    return div.innerHTML;
  }

  scanForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    formError.hidden = true;
    startBtn.disabled = true;

    const target = targetInput.value.trim();
    const nucleiEnabled = nucleiCheckbox.checked;

    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target, nuclei_enabled: nucleiEnabled }),
      });

      if (res.status === 202) {
        logBody.innerHTML = "";
        logLineCount = 0;
        progressFill.style.width = "0%";
        progressBar.setAttribute("aria-valuenow", "0");
        setSeverityCounts({ critical: 0, high: 0, medium: 0, low: 0, info: 0 });
        setStep("Iniciando escaneo…", null, null);
        switchPanel(progressPanel);
      } else {
        const body = await res.json().catch(() => ({}));
        formError.textContent = body.detail || `Error ${res.status}`;
        formError.hidden = false;
      }
    } catch (err) {
      formError.textContent = "No se pudo contactar con el servidor.";
      formError.hidden = false;
    } finally {
      startBtn.disabled = false;
    }
  });

  restartBtn.addEventListener("click", () => {
    targetInput.value = "";
    switchPanel(formPanel);
  });

  connectWebSocket();

  // ---------- Vista: Historial ----------

  const historyList = document.getElementById("history-list");
  const historyEmpty = document.getElementById("history-empty");
  const historyRefreshBtn = document.getElementById("history-refresh");

  async function loadHistory() {
    try {
      const res = await fetch("/api/history");
      const entries = await res.json();
      historyList.innerHTML = "";
      if (!entries || entries.length === 0) {
        historyEmpty.hidden = false;
        return;
      }
      historyEmpty.hidden = true;
      for (const entry of entries) {
        historyList.appendChild(renderHistoryItem(entry));
      }
      if (hasGsap && !prefersReducedMotion) {
        gsap.fromTo(
          "#history-list .history-item",
          { opacity: 0, y: 6 },
          { opacity: 1, y: 0, duration: 0.25, stagger: 0.04, ease: "power1.out" }
        );
      }
    } catch {
      historyList.innerHTML = "";
      historyEmpty.hidden = false;
    }
  }

  function renderHistoryItem(entry) {
    const li = document.createElement("li");
    li.className = "history-item";

    const main = document.createElement("div");
    main.className = "history-item-main";
    const target = document.createElement("span");
    target.className = "history-target";
    target.textContent = entry.target;
    const meta = document.createElement("span");
    meta.className = "history-meta";
    const date = entry.started_at ? new Date(entry.started_at).toLocaleString() : "";
    meta.textContent = `${date} · ${entry.generated_by ?? "offline"}`;
    main.append(target, meta);

    const right = document.createElement("div");
    right.className = "history-item-right";

    const counts = document.createElement("div");
    counts.className = "history-counts";
    for (const sev of ["critical", "high", "medium", "low", "info"]) {
      const n = (entry.severity_counts ?? {})[sev] ?? 0;
      if (n === 0 && sev !== "critical" && sev !== "high") continue;
      const chip = document.createElement("span");
      chip.className = `history-count-chip ${n > 0 ? "nonzero " + sev : ""}`;
      chip.textContent = `${n} ${SEVERITY_LABELS[sev]}`;
      counts.appendChild(chip);
    }

    const links = document.createElement("div");
    links.className = "download-list";
    for (const [name, url] of Object.entries(entry.files ?? {})) {
      if (!name.endsWith(".pdf")) continue;
      const a = document.createElement("a");
      a.href = url;
      a.textContent = name.includes("ejecutivo") ? "Informe ejecutivo" : "Informe técnico";
      a.download = name;
      links.appendChild(a);
    }

    right.append(counts, links);
    li.append(main, right);
    return li;
  }

  historyRefreshBtn.addEventListener("click", loadHistory);

  // ---------- Vista: Configuración ----------

  const configForm = document.getElementById("config-form");
  const allowedTargetsField = document.getElementById("allowed-targets");
  const rateLimitField = document.getElementById("rate-limit");
  const providerOrderField = document.getElementById("provider-order");
  const configStatus = document.getElementById("config-status");

  async function loadConfig() {
    try {
      const res = await fetch("/api/config");
      const cfg = await res.json();
      allowedTargetsField.value = (cfg.allowed_targets ?? []).join("\n");
      rateLimitField.value = cfg.nuclei?.rate_limit ?? "";
      providerOrderField.value = (cfg.summarizer?.provider_order ?? []).join(", ");
      const severities = new Set(cfg.nuclei?.severity ?? []);
      for (const input of document.querySelectorAll('input[name="nuclei_severity"]')) {
        input.checked = severities.has(input.value);
      }
    } catch {
      configStatus.textContent = "No se pudo cargar la configuración actual.";
      configStatus.className = "config-status error";
      configStatus.hidden = false;
    }
  }

  configForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    configStatus.hidden = true;

    const allowedTargets = allowedTargetsField.value
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean);
    const severity = [...document.querySelectorAll('input[name="nuclei_severity"]:checked')].map(
      (el) => el.value
    );
    const providerOrder = providerOrderField.value
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    const payload = {
      allowed_targets: allowedTargets,
      nuclei_severity: severity,
      nuclei_rate_limit: Number(rateLimitField.value) || undefined,
      summarizer_provider_order: providerOrder,
    };

    try {
      const res = await fetch("/api/config", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (res.ok) {
        configStatus.textContent = "Configuración guardada.";
        configStatus.className = "config-status ok";
      } else {
        const body = await res.json().catch(() => ({}));
        configStatus.textContent = body.detail || `Error ${res.status} al guardar.`;
        configStatus.className = "config-status error";
      }
    } catch {
      configStatus.textContent = "No se pudo contactar con el servidor.";
      configStatus.className = "config-status error";
    } finally {
      configStatus.hidden = false;
    }
  });
})();
