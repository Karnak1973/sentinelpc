"use strict";

const state = {
  snapshot: null,
  telemetry: null,
  telemetryFilter: "all",
  memoryView: "grouped", // "grouped" | "all"
  securityFilter: "all", // "all" | "flagged" | "unsigned" | "suspdir" | "external"
  connFilter: "external", // "external" | "all"
  autoTimer: null,
  selectedProcess: null,
  scanning: false,
  checkingTelemetry: false,
};

const RISK_LABELS = {
  safe: "Seguro",
  info: "Info",
  warning: "Revisar",
  high: "Sospechoso",
};

const RISK_CLASS = {
  safe: "pill-safe",
  info: "pill-info",
  warning: "pill-warn",
  high: "pill-danger",
};

const RISK_ORDER = { safe: 0, info: 1, warning: 2, high: 3 };

function $(id) {
  return document.getElementById(id);
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function fmtBytes(bytes) {
  let val = Math.max(0, Number(bytes) || 0);
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i++;
  }
  return i === 0 ? `${Math.round(val)} B` : `${val.toFixed(1)} ${units[i]}`;
}

function sigBadge(status, signer) {
  const s = status || "Unknown";
  if (s === "Valid") {
    const label = signer ? `Válida (${signer})` : "Válida";
    return `<span class="pill pill-safe" title="${escapeHtml(label)}">Firmado</span>`;
  }
  if (s === "NotSigned") {
    return `<span class="pill pill-warn">Sin firma</span>`;
  }
  if (s === "HashMismatch" || s === "NotTrusted") {
    return `<span class="pill pill-danger">Firma inválida</span>`;
  }
  return `<span class="pill pill-muted">No verificada</span>`;
}

function riskBadge(level, score) {
  const cls = RISK_CLASS[level] || "pill-muted";
  const lbl = RISK_LABELS[level] || level;
  const extra = typeof score === "number" && score > 0 ? ` (${score})` : "";
  return `<span class="pill ${cls}">${escapeHtml(lbl + extra)}</span>`;
}

let toastTimer = null;
function showToast(message, isError = false) {
  const el = $("toast");
  el.textContent = message;
  el.classList.toggle("error", isError);
  el.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 3800);
}

function setBanner(message, isError = false) {
  const el = $("statusBanner");
  if (!message) {
    el.classList.add("hidden");
    el.textContent = "";
    return;
  }
  el.textContent = message;
  el.classList.toggle("error", isError);
  el.classList.remove("hidden");
}

async function runScan(includeSignatures = true) {
  if (state.scanning) return;
  state.scanning = true;
  const btn = $("scanBtn");
  btn.disabled = true;
  const dot = btn.querySelector(".btn-dot");
  if (dot) dot.classList.add("spinning");

  try {
    const res = await fetch(`/api/scan?signatures=${includeSignatures ? 1 : 0}`, {
      cache: "no-store",
    });
    if (!res.ok) throw new Error(`Error HTTP ${res.status}`);
    const data = await res.json();
    state.snapshot = data;
    setBanner("");
    renderAll();
  } catch (err) {
    setBanner(`No se pudo completar el escaneo: ${err.message}`, true);
    showToast("Error al escanear el sistema", true);
  } finally {
    state.scanning = false;
    btn.disabled = false;
    if (dot) dot.classList.remove("spinning");
  }
}

function renderAll() {
  if (!state.snapshot) return;
  renderSummary();
  renderCharts();
  renderMemoryTable();
  renderSecurityTable();
  renderNetworkTable();
  renderStartupTable();
}

function renderSummary() {
  const s = state.snapshot.summary;
  const mem = s.memory || {};

  // Admin pill
  const adminBadge = $("adminBadge");
  if (s.is_admin) {
    adminBadge.className = "pill pill-safe";
    adminBadge.textContent = "Administrador";
  } else {
    adminBadge.className = "pill pill-warn";
    adminBadge.textContent = "Usuario estándar (vista limitada)";
  }

  // RAM
  const ramPct = Number(mem.percent) || 0;
  $("kpiRamPct").textContent = `${ramPct.toFixed(1)}%`;
  $("kpiRamDetail").textContent = `${fmtBytes(mem.used_bytes)} de ${fmtBytes(mem.total_bytes)} · Libre ${fmtBytes(mem.avail_bytes)}`;
  const ramBar = $("kpiRamBar");
  ramBar.style.width = `${Math.min(100, ramPct)}%`;
  ramBar.className = "progress-fill" + (ramPct >= 88 ? " danger" : ramPct >= 75 ? " warn" : "");

  // CPU
  const cpuPct = Number(s.cpu_percent) || 0;
  $("kpiCpuPct").textContent = `${cpuPct.toFixed(1)}%`;
  $("kpiCpuDetail").textContent = `${s.cpu_count} núcleos lógicos`;
  const cpuBar = $("kpiCpuBar");
  cpuBar.style.width = `${Math.min(100, cpuPct)}%`;
  cpuBar.className = "progress-fill" + (cpuPct >= 75 ? " danger" : cpuPct >= 50 ? " warn" : "");
  $("fanAlertPill").classList.toggle("hidden", !s.fan_alert);

  // Processes
  $("kpiProcCount").textContent = String(s.total_processes);
  $("kpiAppCount").textContent = `${s.grouped_apps} programas agrupados`;

  // Alerts
  const totalAlerts = (s.high_risk_count || 0) + (s.warning_count || 0);
  $("kpiAlertsCount").textContent = String(totalAlerts);
  $("kpiAlertsDetail").textContent = `${s.high_risk_count || 0} sospechosos · ${s.warning_count || 0} a revisar`;

  // Connections
  $("kpiExtConns").textContent = String(s.external_connections_count || 0);
  $("kpiTotalConns").textContent = `${s.total_connections_count || 0} conexiones TCP totales`;

  $("lastScanLabel").textContent = `Último escaneo: ${s.timestamp}`;
}

function renderCharts() {
  const groups = state.snapshot.groups || [];
  const topRam = [...groups]
    .sort((a, b) => b.working_set_bytes - a.working_set_bytes)
    .slice(0, 8);
  const maxRam = Math.max(1, ...topRam.map((g) => g.working_set_bytes));

  $("ramBarsContainer").innerHTML =
    topRam.length === 0
      ? `<div class="muted">Sin datos de memoria disponibles.</div>`
      : topRam
          .map((g) => {
            const pct = Math.max(2, (g.working_set_bytes / maxRam) * 100);
            const cls = g.risk_level === "high" ? "bar-fill risk-high" : "bar-fill";
            return `
              <div class="bar-row" data-open-group="${escapeHtml(g.key)}">
                <div class="bar-name" title="${escapeHtml(g.name)}">${escapeHtml(g.name)}${g.instance_count > 1 ? ` <span class="muted">(${g.instance_count})</span>` : ""}</div>
                <div class="bar-track"><div class="${cls}" style="width:${pct.toFixed(1)}%"></div></div>
                <div class="bar-val">${escapeHtml(fmtBytes(g.working_set_bytes))}</div>
              </div>`;
          })
          .join("");

  const topCpu = [...groups]
    .sort((a, b) => b.cpu_percent - a.cpu_percent)
    .slice(0, 8);
  const maxCpu = Math.max(1, ...topCpu.map((g) => g.cpu_percent));

  $("cpuBarsContainer").innerHTML =
    topCpu.length === 0
      ? `<div class="muted">Sin datos de CPU disponibles.</div>`
      : topCpu
          .map((g) => {
            const pct = g.cpu_percent > 0 ? Math.max(3, (g.cpu_percent / maxCpu) * 100) : 0;
            const cls = g.risk_level === "high" ? "bar-fill risk-high" : "bar-fill cpu";
            return `
              <div class="bar-row" data-open-group="${escapeHtml(g.key)}">
                <div class="bar-name" title="${escapeHtml(g.name)}">${escapeHtml(g.name)}</div>
                <div class="bar-track"><div class="${cls}" style="width:${pct.toFixed(1)}%"></div></div>
                <div class="bar-val">${g.cpu_percent.toFixed(1)}%</div>
              </div>`;
          })
          .join("");

  document.querySelectorAll("[data-open-group]").forEach((el) => {
    el.addEventListener("click", () => {
      const key = el.getAttribute("data-open-group");
      openGroupDetail(key);
    });
  });
}

function renderMemoryTable() {
  const isGrouped = state.memoryView === "grouped";
  $("colInstOrPid").textContent = isGrouped ? "Instancias" : "PID";
  const query = $("memorySearch").value.trim().toLowerCase();
  const sortBy = $("memorySort").value;

  let rows = isGrouped ? [...(state.snapshot.groups || [])] : [...(state.snapshot.processes || [])];

  if (query) {
    rows = rows.filter((r) => {
      const hay = `${r.name} ${r.exe_path || ""} ${isGrouped ? (r.pids || []).join(" ") : r.pid}`.toLowerCase();
      return hay.includes(query);
    });
  }

  rows.sort((a, b) => {
    if (sortBy === "cpu") return (b.cpu_percent || 0) - (a.cpu_percent || 0);
    if (sortBy === "risk") return (b.risk_score || 0) - (a.risk_score || 0) || (b.working_set_bytes || 0) - (a.working_set_bytes || 0);
    if (sortBy === "name") return String(a.name).localeCompare(String(b.name), "es");
    return (b.working_set_bytes || 0) - (a.working_set_bytes || 0);
  });

  const tbody = $("memoryTableBody");
  if (rows.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">No hay resultados que coincidan con el filtro.</td></tr>`;
    return;
  }

  tbody.innerHTML = rows
    .map((r) => {
      const attr = isGrouped
        ? `data-open-group="${escapeHtml(r.key)}"`
        : `data-open-pid="${Number(r.pid)}"`;
      const instOrPid = isGrouped ? `${r.instance_count}` : `${r.pid}`;
      const pathDisplay = r.exe_path || (r.access_limited ? "Acceso limitado" : "—");
      return `
        <tr ${attr}>
          <td>
            <div class="proc-name-cell">
              <span>${escapeHtml(r.name)}</span>
              ${r.external_connections_count > 0 ? `<span class="pill pill-info" title="Conexiones externas activas">${r.external_connections_count} ext</span>` : ""}
            </div>
          </td>
          <td class="num">${escapeHtml(fmtBytes(r.working_set_bytes))}</td>
          <td class="num">${Number(r.cpu_percent || 0).toFixed(1)}%</td>
          <td class="num">${escapeHtml(instOrPid)}</td>
          <td>${sigBadge(r.signature_status, r.signature_signer)}</td>
          <td>${riskBadge(r.risk_level, r.risk_score)}</td>
          <td class="path-cell" title="${escapeHtml(pathDisplay)}">${escapeHtml(pathDisplay)}</td>
        </tr>`;
    })
    .join("");

  tbody.querySelectorAll("[data-open-group]").forEach((el) => {
    el.addEventListener("click", () => openGroupDetail(el.getAttribute("data-open-group")));
  });
  tbody.querySelectorAll("[data-open-pid]").forEach((el) => {
    el.addEventListener("click", () => openPidDetail(Number(el.getAttribute("data-open-pid"))));
  });
}

function renderSecurityTable() {
  const filter = state.securityFilter;
  const query = $("securitySearch").value.trim().toLowerCase();
  let rows = [...(state.snapshot.processes || [])];

  if (filter === "flagged") {
    rows = rows.filter((p) => p.risk_level === "high" || p.risk_level === "warning");
  } else if (filter === "unsigned") {
    rows = rows.filter((p) => p.signature_status === "NotSigned" || p.signature_status === "HashMismatch" || p.signature_status === "NotTrusted");
  } else if (filter === "suspdir") {
    rows = rows.filter((p) => p.in_suspicious_dir);
  } else if (filter === "external") {
    rows = rows.filter((p) => p.external_connections_count > 0);
  }

  if (query) {
    rows = rows.filter((p) => {
      const hay = `${p.name} ${p.pid} ${p.exe_path || ""} ${(p.reasons || []).join(" ")}`.toLowerCase();
      return hay.includes(query);
    });
  }

  rows.sort(
    (a, b) =>
      (RISK_ORDER[b.risk_level] || 0) - (RISK_ORDER[a.risk_level] || 0) ||
      (b.risk_score || 0) - (a.risk_score || 0) ||
      (b.working_set_bytes || 0) - (a.working_set_bytes || 0)
  );

  const tbody = $("securityTableBody");
  if (rows.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">No hay procesos para este filtro.</td></tr>`;
    return;
  }

  tbody.innerHTML = rows
    .map((p) => {
      const reasonsText =
        (p.reasons || []).length > 0
          ? p.reasons.map((r) => `• ${escapeHtml(r)}`).join("<br>")
          : `<span class="muted">Sin alertas detectadas</span>`;
      return `
        <tr data-sec-pid="${Number(p.pid)}">
          <td><strong>${escapeHtml(p.name)}</strong></td>
          <td class="num">${Number(p.pid)}</td>
          <td>${riskBadge(p.risk_level)}</td>
          <td class="num">${Number(p.risk_score || 0)}</td>
          <td>${sigBadge(p.signature_status, p.signature_signer)}</td>
          <td class="reasons-inline">${reasonsText}</td>
          <td>
            <button class="btn btn-secondary btn-sm" type="button" data-sec-open="${Number(p.pid)}">Inspeccionar</button>
          </td>
        </tr>`;
    })
    .join("");

  tbody.querySelectorAll("[data-sec-pid]").forEach((el) => {
    el.addEventListener("click", () => openPidDetail(Number(el.getAttribute("data-sec-pid"))));
  });
}

function renderNetworkTable() {
  const query = $("networkSearch").value.trim().toLowerCase();
  let conns = [...(state.snapshot.connections || [])];

  if (state.connFilter === "external") {
    conns = conns.filter((c) => c.is_external);
  }
  if (query) {
    conns = conns.filter((c) => {
      const hay = `${c.process_name} ${c.pid} ${c.local_addr}:${c.local_port} ${c.remote_addr}:${c.remote_port} ${c.state}`.toLowerCase();
      return hay.includes(query);
    });
  }

  $("networkCountLabel").textContent = `${conns.length} conexiones`;
  const tbody = $("networkTableBody");
  if (conns.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">No hay conexiones TCP visibles para este filtro.</td></tr>`;
    return;
  }

  tbody.innerHTML = conns
    .map(
      (c) => `
      <tr data-net-pid="${Number(c.pid)}">
        <td><strong>${escapeHtml(c.process_name)}</strong></td>
        <td class="num">${Number(c.pid)}</td>
        <td><code>${escapeHtml(c.local_addr)}:${Number(c.local_port)}</code></td>
        <td><code>${escapeHtml(c.remote_addr)}:${Number(c.remote_port)}</code></td>
        <td><span class="pill pill-muted">${escapeHtml(c.state)}</span></td>
        <td>${c.is_external ? `<span class="pill pill-info">Externa</span>` : `<span class="pill pill-muted">Local</span>`}</td>
        <td>${riskBadge(c.risk_level || "safe")}</td>
      </tr>`
    )
    .join("");

  tbody.querySelectorAll("[data-net-pid]").forEach((el) => {
    el.addEventListener("click", () => openPidDetail(Number(el.getAttribute("data-net-pid"))));
  });
}

function renderStartupTable() {
  const startup = state.snapshot.startup || { items: [], warnings: [] };
  const warningsBox = $("startupWarnings");
  if (startup.warnings && startup.warnings.length > 0) {
    warningsBox.classList.remove("hidden");
    warningsBox.innerHTML = startup.warnings.map((w) => `<div>• ${escapeHtml(w)}</div>`).join("");
  } else {
    warningsBox.classList.add("hidden");
    warningsBox.innerHTML = "";
  }

  const items = startup.items || [];
  const tbody = $("startupTableBody");
  if (items.length === 0) {
    tbody.innerHTML = `<tr><td colspan="4" class="muted">No se encontraron elementos de inicio accesibles.</td></tr>`;
    return;
  }

  tbody.innerHTML = items
    .map(
      (it) => `
      <tr>
        <td><strong>${escapeHtml(it.name)}</strong></td>
        <td class="muted">${escapeHtml(it.source)}</td>
        <td>${it.suspicious ? `<span class="pill pill-warn" title="${escapeHtml(it.reason)}">Revisar</span>` : `<span class="pill pill-safe">Normal</span>`}</td>
        <td class="path-cell" title="${escapeHtml(it.command)}">${escapeHtml(it.command)}</td>
      </tr>`
    )
    .join("");
}

function openGroupDetail(groupKey) {
  if (!state.snapshot) return;
  const g = (state.snapshot.groups || []).find((x) => x.key === groupKey);
  if (!g) return;
  // Pick the highest-risk or highest-RAM PID in the group to inspect
  const groupProcs = (state.snapshot.processes || []).filter((p) => g.pids.includes(p.pid));
  groupProcs.sort(
    (a, b) =>
      (b.risk_score || 0) - (a.risk_score || 0) ||
      (b.working_set_bytes || 0) - (a.working_set_bytes || 0)
  );
  if (groupProcs[0]) {
    openDrawer(groupProcs[0], g);
  }
}

function openPidDetail(pid) {
  if (!state.snapshot) return;
  const proc = (state.snapshot.processes || []).find((p) => p.pid === pid);
  if (!proc) return;
  openDrawer(proc, null);
}

function openDrawer(proc, group) {
  state.selectedProcess = proc;
  $("drawerTitle").textContent = proc.name;
  $("drawerSubtitle").textContent = group
    ? `Instancia principal PID ${proc.pid} · ${group.instance_count} instancia(s) en total`
    : `PID ${proc.pid} · Proceso padre PID ${proc.ppid}`;

  const metrics = [
    { label: "RAM (Working Set)", value: fmtBytes(proc.working_set_bytes) },
    { label: "RAM Privada", value: fmtBytes(proc.private_bytes) },
    { label: "CPU %", value: `${Number(proc.cpu_percent || 0).toFixed(1)}%` },
    { label: "Riesgo", value: `${RISK_LABELS[proc.risk_level] || proc.risk_level} (${proc.risk_score || 0})` },
    { label: "Hilos", value: String(proc.threads || 0) },
    { label: "Inicio", value: proc.create_time || "No disponible" },
  ];
  if (group && group.instance_count > 1) {
    metrics.push({ label: "RAM Total del grupo", value: fmtBytes(group.working_set_bytes) });
    metrics.push({ label: "CPU Total del grupo", value: `${Number(group.cpu_percent || 0).toFixed(1)}%` });
  }

  $("drawerMetrics").innerHTML = metrics
    .map(
      (m) => `
      <div class="detail-box">
        <div class="label">${escapeHtml(m.label)}</div>
        <div class="value">${escapeHtml(m.value)}</div>
      </div>`
    )
    .join("");

  $("drawerPath").textContent = proc.exe_path || (proc.access_limited ? "Acceso limitado (prueba como Administrador)" : "No disponible");
  const sigText =
    proc.signature_status === "Valid"
      ? `Válida — ${proc.signature_signer || "Editor verificado"}`
      : proc.signature_status === "NotSigned"
      ? "Sin firma digital"
      : proc.signature_status === "Unknown"
      ? "No comprobada"
      : `${proc.signature_status}${proc.signature_signer ? " — " + proc.signature_signer : ""}`;
  $("drawerSignature").textContent = sigText;

  const reasons = proc.reasons || [];
  $("drawerReasons").innerHTML =
    reasons.length > 0
      ? reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("")
      : `<li class="muted">No se detectaron señales sospechosas para este proceso.</li>`;

  const procConns = (state.snapshot.connections || []).filter((c) => c.pid === proc.pid);
  $("drawerConnections").innerHTML =
    procConns.length === 0
      ? `<div class="muted">Sin conexiones TCP activas registradas.</div>`
      : procConns
          .map(
            (c) => `
            <div class="conn-item">
              <span>${escapeHtml(c.local_addr)}:${c.local_port} → ${escapeHtml(c.remote_addr)}:${c.remote_port}</span>
              <span>${escapeHtml(c.state)}${c.is_external ? " · EXT" : ""}</span>
            </div>`
          )
          .join("");

  // Reset file inspection box
  const fileBox = $("drawerFileResult");
  fileBox.classList.add("hidden");
  fileBox.innerHTML = "";

  // Enable/disable buttons
  const hasPath = Boolean(proc.exe_path);
  $("inspectFileBtn").disabled = !hasPath;
  $("openLocationBtn").disabled = !hasPath;
  const termBtn = $("terminateBtn");
  termBtn.disabled = Boolean(proc.is_critical);
  termBtn.textContent = proc.is_critical
    ? "Proceso crítico del sistema (protegido)"
    : `Finalizar proceso (PID ${proc.pid})`;

  $("drawerBackdrop").classList.remove("hidden");
  $("detailDrawer").classList.remove("hidden");
}

function closeDrawer() {
  $("drawerBackdrop").classList.add("hidden");
  $("detailDrawer").classList.add("hidden");
  state.selectedProcess = null;
}

async function handleInspectFile() {
  const proc = state.selectedProcess;
  if (!proc || !proc.exe_path) return;
  const btn = $("inspectFileBtn");
  btn.disabled = true;
  btn.textContent = "Calculando SHA-256...";
  try {
    const res = await fetch("/api/inspect-file", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path: proc.exe_path }),
    });
    const data = await res.json();
    const box = $("drawerFileResult");
    box.classList.remove("hidden");
    if (!data.ok) {
      box.innerHTML = `<span class="pill pill-danger">Error</span> ${escapeHtml(data.error || "No se pudo inspeccionar el archivo.")}`;
    } else {
      box.innerHTML = `
        <div><strong>SHA-256:</strong><br><code style="word-break:break-all">${escapeHtml(data.sha256)}</code></div>
        <div style="margin-top:6px"><strong>Tamaño:</strong> ${escapeHtml(fmtBytes(data.size_bytes))} · <strong>Modificado:</strong> ${escapeHtml(data.modified)}</div>
        <div style="margin-top:6px"><strong>Firma:</strong> ${escapeHtml(data.signature_status)}${data.signature_signer ? ` (${escapeHtml(data.signature_signer)})` : ""}</div>
        <div style="margin-top:8px"><a href="${escapeHtml(data.virustotal_url)}" target="_blank" rel="noopener noreferrer">Abrir informe en VirusTotal ↗</a></div>
      `;
    }
  } catch (err) {
    showToast(`Error al inspeccionar archivo: ${err.message}`, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "Calcular SHA-256 y comprobar en VirusTotal";
  }
}

async function handleOpenLocation() {
  const proc = state.selectedProcess;
  if (!proc || !proc.exe_path) return;
  try {
    const res = await fetch("/api/open-location", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path: proc.exe_path }),
    });
    const data = await res.json();
    showToast(data.message || "Acción completada.", !data.ok);
  } catch (err) {
    showToast(`Error al abrir la ubicación: ${err.message}`, true);
  }
}

async function handleTerminate() {
  const proc = state.selectedProcess;
  if (!proc || proc.is_critical) return;
  const okConfirm = window.confirm(
    `¿Seguro que deseas finalizar "${proc.name}" (PID ${proc.pid})?\nCerrar procesos del sistema o aplicaciones activas puede causar pérdida de datos no guardados.`
  );
  if (!okConfirm) return;

  try {
    const res = await fetch("/api/terminate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pid: proc.pid, name: proc.name }),
    });
    const data = await res.json();
    showToast(data.message || "Resultado recibido.", !data.ok);
    if (data.ok) {
      closeDrawer();
      setTimeout(() => runScan(false), 600);
    }
  } catch (err) {
    showToast(`Error al finalizar proceso: ${err.message}`, true);
  }
}

async function loadDefenderStatus() {
  const btn = $("refreshDefenderBtn");
  btn.disabled = true;
  $("defenderSummary").textContent = "Consultando Windows Defender...";
  try {
    const res = await fetch("/api/defender", { cache: "no-store" });
    const data = await res.json();
    const badges = $("defenderBadges");
    if (!data.available) {
      $("defenderSummary").textContent = data.message || "Estado no disponible.";
      badges.innerHTML = `<span class="pill pill-muted">No disponible</span>`;
      return;
    }
    $("defenderSummary").textContent = `Firmas actualizadas: ${data.signatures_updated || "Desconocido"} · Último análisis rápido hace ${data.quick_scan_age_days ?? "?"} día(s).`;
    badges.innerHTML = `
      <span class="pill ${data.antivirus_enabled ? "pill-safe" : "pill-danger"}">
        Antivirus: ${data.antivirus_enabled ? "Activo" : "Desactivado"}
      </span>
      <span class="pill ${data.realtime_enabled ? "pill-safe" : "pill-danger"}">
        Protección en tiempo real: ${data.realtime_enabled ? "Activa" : "Desactivada"}
      </span>
    `;
  } catch (err) {
    $("defenderSummary").textContent = `Error al consultar Defender: ${err.message}`;
  } finally {
    btn.disabled = false;
  }
}

function activateTab(tabName) {
  document.querySelectorAll(".tab").forEach((t) => {
    const active = t.getAttribute("data-tab") === tabName;
    t.classList.toggle("active", active);
    t.setAttribute("aria-selected", active ? "true" : "false");
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `tab-${tabName}`);
  });
}

async function runTelemetryCheck(switchTab = false) {
  if (switchTab) activateTab("telemetry");
  if (state.checkingTelemetry) return;
  state.checkingTelemetry = true;

  const topBtn = $("telemetryTopBtn");
  const reBtn = $("recheckTelemetryBtn");
  topBtn.disabled = true;
  reBtn.disabled = true;
  $("telemetrySummaryText").textContent = "Analizando servicios, políticas de registro, tareas programadas y llamadas externas...";

  try {
    const res = await fetch("/api/telemetry", { cache: "no-store" });
    if (!res.ok) throw new Error(`Error HTTP ${res.status}`);
    const data = await res.json();
    state.telemetry = data;
    renderTelemetry();
    showToast("Chequeo de métricas de Windows completado.");
  } catch (err) {
    $("telemetrySummaryText").textContent = `No se pudo completar el chequeo: ${err.message}`;
    showToast("Error al comprobar métricas de Windows", true);
  } finally {
    state.checkingTelemetry = false;
    topBtn.disabled = false;
    reBtn.disabled = false;
  }
}

function renderTelemetry() {
  const data = state.telemetry;
  if (!data) return;
  const s = data.summary || {};

  $("telemetrySummaryText").textContent =
    `Último chequeo: ${data.timestamp}. ` +
    (data.is_admin
      ? "Ejecutando como Administrador: puedes desactivar y restaurar servicios, políticas y tareas."
      : "Ejecutando como usuario estándar: algunos cambios de HKLM, servicios o tareas requieren ejecutar iniciar.bat como Administrador.");

  $("telemetryStatsRow").innerHTML = `
    <span class="pill ${s.recommended_active_count > 0 ? "pill-warn" : "pill-safe"}">
      ${s.recommended_active_count || 0} recomendadas activas
    </span>
    <span class="pill pill-info">
      ${s.active_removable_count || 0} métricas activas quitables
    </span>
    <span class="pill pill-safe">
      ${s.disabled_count || 0} desactivadas
    </span>
    <span class="pill ${s.high_freq_callers_count > 0 ? "pill-danger" : "pill-muted"}">
      ${s.external_callers_count || 0} apps con llamadas externas (${s.high_freq_callers_count || 0} alta frecuencia)
    </span>
    <span class="pill pill-muted">
      ${s.samples_recorded || 0} muestras registradas
    </span>
  `;

  $("disableRecommendedBtn").disabled = (s.recommended_active_count || 0) === 0;

  const warningsBox = $("telemetryWarnings");
  if (data.warnings && data.warnings.length > 0) {
    warningsBox.classList.remove("hidden");
    warningsBox.innerHTML = data.warnings.map((w) => `<div>• ${escapeHtml(w)}</div>`).join("");
  } else {
    warningsBox.classList.add("hidden");
    warningsBox.innerHTML = "";
  }

  // External callers table
  const callers = data.external_callers || [];
  const callersBody = $("callersTableBody");
  if (callers.length === 0) {
    callersBody.innerHTML = `<tr><td colspan="7" class="muted">No se han detectado programas con conexiones externas en los escaneos actuales.</td></tr>`;
  } else {
    callersBody.innerHTML = callers
      .map((c, idx) => {
        const freqCls = c.frequency === "alta" ? "pill-danger" : c.frequency === "media" ? "pill-warn" : "pill-info";
        const freqLabel = `${c.frequency.charAt(0).toUpperCase() + c.frequency.slice(1)} (${c.samples_seen}/${c.total_samples})`;
        const ips = (c.remote_ips || []).slice(0, 4).join(", ");
        const ports = (c.remote_ports || []).slice(0, 4).join(", ");
        const ipDisplay = [ips, ports ? `puertos: ${ports}` : ""].filter(Boolean).join(" · ") || "—";
        return `
          <tr data-inv-idx="${idx}">
            <td><strong>${escapeHtml(c.name)}</strong></td>
            <td><span class="pill pill-muted">${escapeHtml(c.category)}</span></td>
            <td class="num">${Number(c.active_conns || 0)} <span class="muted">(máx ${Number(c.max_conns || 0)})</span></td>
            <td><span class="pill ${freqCls}">${escapeHtml(freqLabel)}</span></td>
            <td class="ips-cell">${escapeHtml(ipDisplay)}</td>
            <td class="why-cell">${escapeHtml(c.why)}</td>
            <td>
              <button class="btn btn-accent-outline btn-sm" type="button" data-inv-btn="${idx}">Investigar</button>
            </td>
          </tr>`;
      })
      .join("");

    callersBody.querySelectorAll("[data-inv-idx]").forEach((row) => {
      row.addEventListener("click", () => {
        const idx = Number(row.getAttribute("data-inv-idx"));
        if (callers[idx]) openInvestigateDrawer(callers[idx]);
      });
    });
  }

  // Telemetry items table
  const filter = state.telemetryFilter;
  let items = [...(data.items || [])];
  if (filter === "active") {
    items = items.filter((it) => it.status === "active" && it.safe_to_disable);
  } else if (filter === "recommended") {
    items = items.filter((it) => it.recommended && it.safe_to_disable);
  } else if (filter === "service" || filter === "registry" || filter === "task") {
    items = items.filter((it) => it.kind === filter);
  }

  const kindLabels = { service: "Servicio", registry: "Registro", task: "Tarea" };
  const statusMap = {
    active: ["pill-warn", "Activa"],
    manual: ["pill-info", "Manual"],
    disabled: ["pill-safe", "Desactivada"],
    not_found: ["pill-muted", "No existe"],
    unavailable: ["pill-muted", "No accesible"],
    access_denied: ["pill-danger", "Acceso denegado"],
    unknown: ["pill-muted", "Desconocido"],
  };

  const tbody = $("telemetryItemsBody");
  if (items.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="muted">No hay métricas para este filtro.</td></tr>`;
    return;
  }

  tbody.innerHTML = items
    .map((it) => {
      const [stCls, stLbl] = statusMap[it.status] || ["pill-muted", it.status];
      const recBadge = !it.safe_to_disable
        ? `<span class="pill pill-muted">No tocar</span>`
        : it.recommended
        ? `<span class="pill pill-warn">Recomendado quitar</span>`
        : `<span class="pill pill-info">Opcional</span>`;

      let actionHtml = `<span class="muted">—</span>`;
      if (!it.safe_to_disable) {
        actionHtml = `<span class="muted">Protegido</span>`;
      } else if (it.status === "disabled") {
        actionHtml = `<button class="btn btn-secondary btn-sm" type="button" data-taction="enable" data-tid="${escapeHtml(it.id)}">Restaurar</button>`;
      } else if (it.status === "active" || it.status === "manual" || it.status === "access_denied") {
        actionHtml = `<button class="btn btn-danger btn-sm" type="button" data-taction="disable" data-tid="${escapeHtml(it.id)}">Desactivar</button>`;
      }

      return `
        <tr>
          <td>
            <strong>${escapeHtml(it.name)}</strong>
            <div class="muted" style="font-size:11px;font-family:Consolas,monospace">${escapeHtml(it.target)}</div>
          </td>
          <td><span class="pill pill-muted">${escapeHtml(kindLabels[it.kind] || it.kind)}</span></td>
          <td><span class="pill ${stCls}">${escapeHtml(stLbl)}</span></td>
          <td>${recBadge}</td>
          <td class="why-cell">${escapeHtml(it.description)}</td>
          <td>${actionHtml}</td>
        </tr>`;
    })
    .join("");

  tbody.querySelectorAll("[data-taction]").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const id = btn.getAttribute("data-tid");
      const action = btn.getAttribute("data-taction");
      handleTelemetryAction(id, action, btn);
    });
  });
}

async function handleTelemetryAction(id, action, btn) {
  const label = action === "disable" ? "desactivar" : "restaurar";
  if (action === "disable") {
    const ok = window.confirm(
      `¿Quieres desactivar esta métrica/servicio de Windows?\nPodrás restaurarlo en cualquier momento desde esta misma lista.`
    );
    if (!ok) return;
  }

  btn.disabled = true;
  try {
    const res = await fetch("/api/telemetry/action", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id, action }),
    });
    const data = await res.json();
    showToast(data.message || `Acción ${label} completada.`, !data.ok);
    if (data.ok) {
      await runTelemetryCheck(false);
    }
  } catch (err) {
    showToast(`Error al ${label}: ${err.message}`, true);
  } finally {
    btn.disabled = false;
  }
}

async function handleDisableRecommended() {
  const ok = window.confirm(
    "Se desactivarán todas las métricas, servicios y tareas de telemetría marcadas como 'Recomendado quitar'.\nTodos los cambios son reversibles desde esta pestaña. ¿Continuar?"
  );
  if (!ok) return;

  const btn = $("disableRecommendedBtn");
  btn.disabled = true;
  btn.textContent = "Desactivando...";
  try {
    const res = await fetch("/api/telemetry/disable-recommended", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    const data = await res.json();
    const msg = `Desactivadas: ${data.succeeded || 0} · Omitidas: ${data.skipped || 0} · Con error: ${data.failed || 0}`;
    showToast(msg, (data.failed || 0) > 0 && (data.succeeded || 0) === 0);
    await runTelemetryCheck(false);
  } catch (err) {
    showToast(`Error al desactivar recomendadas: ${err.message}`, true);
  } finally {
    btn.textContent = "Desactivar recomendadas";
  }
}

async function openInvestigateDrawer(caller) {
  $("invTitle").textContent = caller.name || "Programa";
  $("invSubtitle").textContent = "Analizando proceso padre, editor y organizaciones de destino...";
  $("invBody").innerHTML = `<div class="muted">Resolviendo información del proceso y dominios inversos (rDNS)...</div>`;
  $("invBackdrop").classList.remove("hidden");
  $("invDrawer").classList.remove("hidden");

  try {
    const res = await fetch("/api/telemetry/investigate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: caller.name,
        pids: caller.pids || [],
        remote_ips: caller.remote_ips || [],
        do_rdns: true,
      }),
    });
    if (!res.ok) throw new Error(`Error HTTP ${res.status}`);
    const data = await res.json();
    renderInvestigationReport(data);
  } catch (err) {
    $("invBody").innerHTML = `<div class="status-banner error">No se pudo investigar el programa: ${escapeHtml(err.message)}</div>`;
  }
}

function renderInvestigationReport(data) {
  const verdictCls =
    data.verdict_level === "safe"
      ? "pill-safe"
      : data.verdict_level === "warning"
      ? "pill-warn"
      : data.verdict_level === "high"
      ? "pill-danger"
      : "pill-info";
  $("invSubtitle").innerHTML = `<span class="pill ${verdictCls}">${escapeHtml(data.verdict || "")}</span>`;

  const who = data.who || {};
  const toWhom = data.to_whom || {};
  const orgPills = (toWhom.organizations || [])
    .map((o) => `<span class="pill pill-info">${escapeHtml(o.organization)} (${o.count})</span>`)
    .join(" ");

  const destRows = (toWhom.destinations || [])
    .map(
      (d) => `
      <tr>
        <td>
          <code>${escapeHtml(d.ip)}</code>
          <div class="muted" style="font-size:11px">${escapeHtml(d.port_purpose)}</div>
        </td>
        <td>
          <strong>${escapeHtml(d.organization)}</strong>
          <div class="muted" style="font-size:11px;word-break:break-all">${escapeHtml(d.hostname)}</div>
        </td>
        <td class="muted" style="font-size:11.5px">${escapeHtml(d.explanation)}</td>
      </tr>`
    )
    .join("");

  const parentLabel =
    who.parent_name && who.parent_name !== "No disponible" && who.parent_name !== "—"
      ? `${who.parent_name}${who.parent_pid ? ` (PID ${who.parent_pid})` : ""}`
      : who.parent_name || "No disponible";

  $("invBody").innerHTML = `
    <div class="inv-card">
      <h3>1. ¿Quién lo usa?</h3>
      <div class="inv-kv">
        <div class="k">Proceso</div>
        <div class="v"><strong>${escapeHtml(who.process_name)}</strong> ${who.pids && who.pids.length ? `(PID ${escapeHtml(who.pids.join(", "))})` : ""}</div>
        <div class="k">Lanzado por</div>
        <div class="v">${escapeHtml(parentLabel)}</div>
        <div class="k">Empresa / Editor</div>
        <div class="v">${escapeHtml(who.company_name || "No disponible")}</div>
        <div class="k">Descripción</div>
        <div class="v">${escapeHtml(who.file_description || "No disponible")}</div>
        <div class="k">Ruta</div>
        <div class="v"><code>${escapeHtml(who.exe_path || "No disponible")}</code></div>
        <div class="k">Línea de comandos</div>
        <div class="v" style="font-family:Consolas,monospace;font-size:11.5px">${escapeHtml(who.command_line || "No disponible")}</div>
      </div>
    </div>

    <div class="inv-card">
      <h3>2. ¿Por qué hace estas llamadas?</h3>
      <p style="margin:0;font-size:13px;color:#e2e8f0">${escapeHtml(data.why || "")}</p>
    </div>

    <div class="inv-card">
      <h3>3. ¿A quién informa?</h3>
      <p style="margin:0 0 8px;font-size:12.5px;color:#cbd5e1">${escapeHtml(toWhom.summary || "")}</p>
      <div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:8px">${orgPills}</div>
      ${
        destRows
          ? `<div class="table-wrap">
              <table class="inv-dest-table">
                <thead>
                  <tr>
                    <th>IP / Puerto</th>
                    <th>Organización / Dominio (rDNS)</th>
                    <th>Qué suele ser</th>
                  </tr>
                </thead>
                <tbody>${destRows}</tbody>
              </table>
            </div>`
          : `<div class="muted">Sin destinos externos registrados.</div>`
      }
    </div>
  `;
}

function closeInvestigateDrawer() {
  $("invBackdrop").classList.add("hidden");
  $("invDrawer").classList.add("hidden");
}

function setupEvents() {
  // Tabs
  document.querySelectorAll(".tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      const target = tab.getAttribute("data-tab");
      activateTab(target);
      if (target === "telemetry" && !state.telemetry) {
        runTelemetryCheck(false);
      }
    });
  });

  // Top controls
  $("scanBtn").addEventListener("click", () => runScan(true));
  $("telemetryTopBtn").addEventListener("click", () => runTelemetryCheck(true));
  $("recheckTelemetryBtn").addEventListener("click", () => runTelemetryCheck(false));
  $("disableRecommendedBtn").addEventListener("click", handleDisableRecommended);
  $("exportBtn").addEventListener("click", () => {
    window.location.href = "/api/report";
  });

  // Telemetry filters
  document.querySelectorAll("#telemetryFilters .chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      state.telemetryFilter = chip.getAttribute("data-tfilter");
      document.querySelectorAll("#telemetryFilters .chip").forEach((c) => {
        c.classList.toggle("active", c === chip);
      });
      renderTelemetry();
    });
  });
  $("autoRefreshSelect").addEventListener("change", (e) => {
    clearInterval(state.autoTimer);
    state.autoTimer = null;
    const secs = Number(e.target.value) || 0;
    if (secs > 0) {
      state.autoTimer = setInterval(() => runScan(false), secs * 1000);
    }
  });

  // Memory view toggle
  $("viewGroupedBtn").addEventListener("click", () => {
    state.memoryView = "grouped";
    $("viewGroupedBtn").classList.add("active");
    $("viewAllBtn").classList.remove("active");
    renderMemoryTable();
  });
  $("viewAllBtn").addEventListener("click", () => {
    state.memoryView = "all";
    $("viewAllBtn").classList.add("active");
    $("viewGroupedBtn").classList.remove("active");
    renderMemoryTable();
  });
  $("memorySearch").addEventListener("input", renderMemoryTable);
  $("memorySort").addEventListener("change", renderMemoryTable);

  // Security filters
  document.querySelectorAll("#securityFilters .chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      state.securityFilter = chip.getAttribute("data-filter");
      document.querySelectorAll("#securityFilters .chip").forEach((c) => {
        c.classList.toggle("active", c === chip);
      });
      renderSecurityTable();
    });
  });
  $("securitySearch").addEventListener("input", renderSecurityTable);
  $("refreshDefenderBtn").addEventListener("click", loadDefenderStatus);

  // Network filters
  $("connExternalBtn").addEventListener("click", () => {
    state.connFilter = "external";
    $("connExternalBtn").classList.add("active");
    $("connAllBtn").classList.remove("active");
    renderNetworkTable();
  });
  $("connAllBtn").addEventListener("click", () => {
    state.connFilter = "all";
    $("connAllBtn").classList.add("active");
    $("connExternalBtn").classList.remove("active");
    renderNetworkTable();
  });
  $("networkSearch").addEventListener("input", renderNetworkTable);

  // Drawer
  $("drawerBackdrop").addEventListener("click", closeDrawer);
  $("drawerCloseBtn").addEventListener("click", closeDrawer);
  $("invBackdrop").addEventListener("click", closeInvestigateDrawer);
  $("invCloseBtn").addEventListener("click", closeInvestigateDrawer);
  $("inspectFileBtn").addEventListener("click", handleInspectFile);
  $("openLocationBtn").addEventListener("click", handleOpenLocation);
  $("terminateBtn").addEventListener("click", handleTerminate);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeDrawer();
      closeInvestigateDrawer();
    }
  });
}

document.addEventListener("DOMContentLoaded", () => {
  setupEvents();
  runScan(true);
});
