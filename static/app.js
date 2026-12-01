/* PortManager dashboard mantığı */
"use strict";

const $ = (sel) => document.querySelector(sel);

const state = {
  system: null,
  rows: [],
  summary: null,
  notice: null,
  expanded: new Set(), // "proto|ip|port|pid" anahtarlı genişletilmiş satırlar
  timer: null,
  modal: null, // {type: "kill"|"block", payload}
};

const RISK_LABELS = {
  CRITICAL: "KRİTİK",
  HIGH: "YÜKSEK",
  MEDIUM: "ORTA",
  LOW: "DÜŞÜK",
  INFO: "BİLGİ",
};

const DIR_LABELS = { in: "Gelen", out: "Giden" };

// --- Yardımcılar ------------------------------------------------------------

function esc(value) {
  if (value === null || value === undefined) return "";
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function toast(message, type = "info") {
  const el = document.createElement("div");
  el.className = `toast toast-${type}`;
  el.textContent = message;
  $("#toasts").appendChild(el);
  setTimeout(() => el.remove(), 5000);
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const body = await res.json();
      if (body && body.detail) detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
    } catch (_) { /* gövde JSON değilse yoksay */ }
    throw new Error(detail);
  }
  return res.json();
}

// --- Sistem bilgisi ---------------------------------------------------------

async function loadSystem() {
  try {
    state.system = await api("/api/system");
    renderSystem();
  } catch (err) {
    toast(`Sistem bilgisi alınamadı: ${err.message}`, "error");
  }
}

function renderSystem() {
  const s = state.system;
  if (!s) return;
  $("#badgePlatform").textContent = `${s.platform} · py${s.python}`;
  const elevBadge = $("#badgeElevated");
  elevBadge.textContent = s.elevated ? "Yönetici" : "Standart yetki";
  elevBadge.className = `badge ${s.elevated ? "badge-ok" : "badge-warn"}`;

  const banner = $("#bannerWarning");
  if (!s.elevated && s.hint) {
    banner.classList.remove("hidden");
    $("#bannerWarningText").textContent = s.hint;
    const btn = $("#btnElevate");
    btn.classList.toggle("hidden", !s.can_relaunch_elevated);
  } else {
    banner.classList.add("hidden");
  }

  $("#fwHint").textContent = s.firewall_tool
    ? `Firewall aracı: ${s.firewall_tool}. Engelleme kuralları yalnızca bu araç üzerinden uygulanır.`
    : "Bu platformda kullanılabilir firewall aracı bulunamadı — engelleme devre dışı.";
}

// --- Bağlantı listesi --------------------------------------------------------

async function loadConnections() {
  const listeningOnly = !$("#chkShowAll").checked;
  try {
    const data = await api(`/api/connections?listening_only=${listeningOnly}`);
    state.rows = data.rows || [];
    state.summary = data.summary || null;
    state.notice = data.notice || null;
    renderSummary();
    renderNotice();
    renderTable();
  } catch (err) {
    toast(`Bağlantılar alınamadı: ${err.message}`, "error");
  }
}

function renderSummary() {
  const s = state.summary;
  if (!s) return;
  $("#statTotal").textContent = s.total;
  $("#statListening").textContent = s.listening;
  const by = s.by_level || {};
  $("#statCritical").textContent = by.CRITICAL ?? 0;
  $("#statHigh").textContent = by.HIGH ?? 0;
  $("#statMedium").textContent = by.MEDIUM ?? 0;
  $("#statLow").textContent = (by.LOW ?? 0) + (by.INFO ?? 0);
}

function renderNotice() {
  const banner = $("#bannerNotice");
  if (state.notice) {
    banner.classList.remove("hidden");
    $("#bannerNoticeText").textContent = state.notice;
  } else {
    banner.classList.add("hidden");
  }
}

function filteredRows() {
  const q = $("#txtSearch").value.trim().toLowerCase();
  const proto = $("#selProtocol").value;
  const risk = $("#selRisk").value;

  let rows = [...state.rows];
  if (proto) rows = rows.filter((r) => r.protocol === proto);
  if (risk) rows = rows.filter((r) => r.analysis && r.analysis.level === risk);
  if (q) {
    rows = rows.filter((r) => {
      const hay = [
        r.local_port, r.local_ip, r.remote_ip, r.pid,
        r.process && r.process.name,
        r.process && r.process.exe,
        r.analysis && r.analysis.service,
      ].filter(Boolean).join(" ").toLowerCase();
      return hay.includes(q);
    });
  }
  // Kritik önce, sonra port sırası
  rows.sort((a, b) => {
    const sa = (a.analysis && a.analysis.score) || 0;
    const sb = (b.analysis && b.analysis.score) || 0;
    if (sb !== sa) return sb - sa;
    return (a.local_port || 0) - (b.local_port || 0);
  });
  return rows;
}

function rowKey(r) {
  return `${r.protocol}|${r.local_ip}|${r.local_port}|${r.pid}|${r.remote_ip}|${r.remote_port}`;
}

function renderTable() {
  const tbody = $("#portsBody");
  const rows = filteredRows();
  $("#rowCount").textContent = `${rows.length} kayıt gösteriliyor`;

  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="9" class="empty">Kayıt yok (filtreleri değiştirmeyi deneyin)</td></tr>';
    return;
  }

  const html = [];
  for (const r of rows) {
    const key = rowKey(r);
    const a = r.analysis || {};
    const p = r.process || {};
    const isExpanded = state.expanded.has(key);
    const level = a.level || "INFO";
    const score = a.score ?? "";

    const processHtml = p.kernel
      ? `<span class="process-name denied">${esc(p.name || "Çekirdek")}</span>`
      : p.denied && !p.name
        ? '<span class="denied">bilgi alınamadı (yetki gerekli)</span>'
        : `<span class="process-name${p.self ? " process-self" : ""}">${esc(p.name || "?")}</span>`;

    const userHtml = p.user
      ? esc(p.user)
      : p.denied
        ? '<span class="denied">yetki gerekli</span>'
        : "—";

    html.push(`
      <tr class="expandable" data-key="${esc(key)}">
        <td><span class="risk-badge risk-${level}">${RISK_LABELS[level] || level}</span><span class="score-dim">${score}</span></td>
        <td><span class="proto-${r.protocol}">${r.protocol}</span></td>
        <td class="mono">${esc(r.local_ip || "*")}:${r.local_port ?? "*"}</td>
        <td class="mono">${r.remote_ip ? `${esc(r.remote_ip)}:${r.remote_port}` : "—"}</td>
        <td>${esc(r.state)}</td>
        <td class="mono">${r.pid ?? "—"}</td>
        <td>${processHtml}</td>
        <td>${userHtml}</td>
        <td class="td-actions">
          ${p.kernel || p.self ? "" : `<button class="btn btn-sm btn-danger" data-action="kill" data-pid="${r.pid ?? ""}" data-name="${esc(p.name || "?")}">Sonlandır</button>`}
          <button class="btn btn-sm btn-block" data-action="block" data-port="${r.local_port ?? ""}" data-proto="${r.protocol}">Engelle</button>
        </td>
      </tr>`);

    if (isExpanded) {
      const reasons = (a.reasons || []).map((x) => `<li>${esc(x)}</li>`).join("");
      const meta = [
        p.exe ? `EXE: ${esc(p.exe)}` : null,
        p.cmdline ? `Komut: ${esc(p.cmdline)}` : null,
        a.service ? `Hizmet: ${esc(a.service)}` : null,
      ].filter(Boolean).join(" · ");
      html.push(`
        <tr class="detail-row">
          <td colspan="9">
            <div class="detail-box">
              <strong>Analiz gerekçeleri:</strong>
              <ul>${reasons || "<li>—</li>"}</ul>
              <div class="detail-meta">${meta || "Ek bilgi yok"}</div>
            </div>
          </td>
        </tr>`);
    }
  }
  tbody.innerHTML = html.join("");
}

// --- Firewall kuralları -------------------------------------------------------

async function loadFirewallRules() {
  try {
    const data = await api("/api/firewall/rules");
    renderFirewallRules(data.rules || []);
  } catch (err) {
    $("#fwBody").innerHTML = `<tr><td colspan="7" class="empty">Kurallar okunamadı: ${esc(err.message)}</td></tr>`;
  }
}

function renderFirewallRules(rules) {
  const tbody = $("#fwBody");
  if (!rules.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="empty">PortManager tarafından oluşturulmuş kural yok</td></tr>';
    return;
  }
  tbody.innerHTML = rules
    .map(
      (r) => `
      <tr>
        <td class="mono">${esc(r.name)}</td>
        <td class="mono">${r.port}</td>
        <td><span class="proto-${r.protocol}">${r.protocol}</span></td>
        <td>${DIR_LABELS[r.direction] || r.direction}</td>
        <td><span class="risk-badge ${r.active ? "risk-HIGH" : "risk-INFO"}">${r.active ? "AKTİF" : "PASİF"}</span></td>
        <td>${esc(r.created_at || "—")}</td>
        <td class="td-actions"><button class="btn btn-sm btn-secondary" data-fw="unblock" data-port="${r.port}" data-proto="${r.protocol}" data-dir="${r.direction}">Kaldır</button></td>
      </tr>`
    )
    .join("");
}

// --- Modal --------------------------------------------------------------------

function openModal(config) {
  state.modal = config;
  $("#modalTitle").textContent = config.title;
  $("#modalBody").textContent = config.body;
  const extra = $("#modalExtra");
  if (config.type === "block") {
    extra.classList.remove("hidden");
    $("#chkTcp").checked = config.protocols.includes("TCP");
    $("#chkUdp").checked = config.protocols.includes("UDP");
    $("#selDirection").value = config.direction || "in";
    $("#modalConfirm").textContent = "Engelle";
  } else {
    extra.classList.add("hidden");
    $("#modalConfirm").textContent = config.type === "kill" ? "Sonlandır" : "Onayla";
  }
  $("#modalOverlay").classList.remove("hidden");
}

function closeModal() {
  state.modal = null;
  $("#modalOverlay").classList.add("hidden");
}

async function confirmModal() {
  const cfg = state.modal;
  if (!cfg) return;
  closeModal();
  try {
    if (cfg.type === "kill") {
      const res = await api("/api/kill", { method: "POST", body: JSON.stringify({ pid: cfg.pid }) });
      toast(res.message, res.ok ? "success" : "error");
    } else if (cfg.type === "block") {
      const protocols = [];
      if ($("#chkTcp").checked) protocols.push("TCP");
      if ($("#chkUdp").checked) protocols.push("UDP");
      if (!protocols.length) {
        toast("En az bir protokol (TCP/UDP) seçmelisiniz.", "error");
        return;
      }
      const direction = $("#selDirection").value;
      const res = await api("/api/block", {
        method: "POST",
        body: JSON.stringify({
          port: cfg.port,
          protocol: protocols.length === 2 ? "BOTH" : protocols[0],
          direction,
        }),
      });
      toast(res.message, res.ok ? "success" : "error");
      loadFirewallRules();
    }
  } catch (err) {
    toast(`İşlem başarısız: ${err.message}`, "error");
  }
  loadConnections();
}

// --- Olay bağlama ---------------------------------------------------------------

document.addEventListener("click", (ev) => {
  const actionBtn = ev.target.closest("[data-action]");
  if (actionBtn) {
    ev.stopPropagation();
    if (actionBtn.dataset.action === "kill") {
      const pid = parseInt(actionBtn.dataset.pid, 10);
      const name = actionBtn.dataset.name || `PID ${pid}`;
      openModal({
        type: "kill",
        title: "Süreç sonlandırma onayı",
        body: `${name} (PID ${pid}) sonlandırılacak.\nSürecin açık dosyaları, oturumları ve tamamlanmamış işleri kaybolabilir. Devam edilsin mi?`,
        pid,
      });
    } else if (actionBtn.dataset.action === "block") {
      const port = parseInt(actionBtn.dataset.port, 10);
      const proto = actionBtn.dataset.proto || "TCP";
      openModal({
        type: "block",
        title: "Port engelleme onayı",
        body: `Port ${port} için Windows/Linux/macOS güvenlik duvarına engelleme kuralı eklenecek.\nKuralı daha sonra aşağıdaki kurallar bölümünden kaldırabilirsiniz.`,
        port,
        protocols: proto === "UDP" ? ["UDP"] : ["TCP"],
        direction: "in",
      });
    }
    return;
  }

  const fwBtn = ev.target.closest("[data-fw]");
  if (fwBtn && fwBtn.dataset.fw === "unblock") {
    const { port, proto, dir } = fwBtn.dataset;
    (async () => {
      try {
        const res = await api("/api/unblock", {
          method: "POST",
          body: JSON.stringify({ port: parseInt(port, 10), protocol: proto, direction: dir }),
        });
        toast(res.message, res.ok ? "success" : "error");
      } catch (err) {
        toast(`Kural kaldırılamadı: ${err.message}`, "error");
      }
      loadFirewallRules();
    })();
    return;
  }

  // Satır tıklaması → detay aç/kapat
  const row = ev.target.closest("tr.expandable");
  if (row) {
    const key = row.dataset.key;
    if (state.expanded.has(key)) state.expanded.delete(key);
    else state.expanded.add(key);
    renderTable();
  }
});

$("#modalCancel").addEventListener("click", closeModal);
$("#modalConfirm").addEventListener("click", confirmModal);
$("#modalOverlay").addEventListener("click", (ev) => {
  if (ev.target === $("#modalOverlay")) closeModal();
});
document.addEventListener("keydown", (ev) => {
  if (ev.key === "Escape") closeModal();
});

$("#btnRefresh").addEventListener("click", () => {
  loadConnections();
  loadSystem();
});
$("#btnFwRefresh").addEventListener("click", loadFirewallRules);
$("#chkShowAll").addEventListener("change", loadConnections);
$("#txtSearch").addEventListener("input", renderTable);
$("#selProtocol").addEventListener("change", renderTable);
$("#selRisk").addEventListener("change", renderTable);

$("#chkAutoRefresh").addEventListener("change", () => {
  if (state.timer) {
    clearInterval(state.timer);
    state.timer = null;
  }
  if ($("#chkAutoRefresh").checked) startAutoRefresh();
});

$("#btnElevate").addEventListener("click", async () => {
  const button = $("#btnElevate");
  button.disabled = true;
  try {
    const res = await api("/api/relaunch-elevated", { method: "POST" });
    toast(res.message, res.ok ? "success" : "error");
    if (!res.ok) return;

    for (let attempt = 0; attempt < 35; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 1000));
      try {
        const system = await api("/api/system", { cache: "no-store" });
        if (system.elevated) {
          window.location.reload();
          return;
        }
      } catch (_) { /* Sunucu aynı portta yeniden açılana kadar bekle. */ }
    }
    toast("Yönetici olarak yeniden başlatma doğrulanamadı.", "error");
  } catch (err) {
    toast(`İşlem başarısız: ${err.message}`, "error");
  } finally {
    button.disabled = false;
  }
});

function startAutoRefresh() {
  state.timer = setInterval(loadConnections, 5000);
}

// --- Başlangıç -------------------------------------------------------------------

loadSystem();
loadConnections();
loadFirewallRules();
startAutoRefresh();
