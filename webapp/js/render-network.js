import {
  $,
  askConfirm,
  escapeHtml,
  formatBytesMB,
  formatUptime,
  haptic,
  showToast,
  state,
} from "./state.js";
import { apiCall, dispatchAction, sendServerlessCommand } from "./transport.js";

export function renderNetwork() {
  renderRoutersMonitoring();
  renderWolSection();
  renderUnifi();
}

export function renderRoutersMonitoring() {
  const container = $("network-routers-list");
  if (!state.routers.length) {
    container.innerHTML = `<div class="item-meta">Роутеры не найдены</div>`;
    return;
  }

  container.innerHTML = state.routers
    .map((r) => {
      if (!r.ok) {
        return `
          <div class="list-item">
            <div class="list-item-row">
              <div class="item-title">📡 ${escapeHtml(r.name)} (${escapeHtml(r.ip)})</div>
              <span class="status-badge status-err">Офлайн</span>
            </div>
            <div class="item-meta">${escapeHtml(r.error || "Ошибка связи")}</div>
          </div>
        `;
      }
      const mem = r.memory || {};
      const load = (r.load_avg || [0, 0, 0]).join(" / ");
      return `
        <div class="list-item">
          <div class="list-item-row">
            <div>
              <div class="item-title">
                📡 ${escapeHtml(r.hostname || r.name)}
                <span class="status-badge status-on">Онлайн</span>
              </div>
              <div class="item-meta">
                ${escapeHtml(r.model)} • ${escapeHtml(r.version)} • ${escapeHtml(r.ip)}
              </div>
            </div>
            <button class="btn btn-sm btn-danger-soft" data-reboot-router="${escapeHtml(r.name)}">
              🔄 Ребут
            </button>
          </div>

          <div class="metrics-grid">
            <div class="metric-chip">
              <span class="metric-chip-label">Uptime</span>
              <span class="metric-chip-val">${formatUptime(r.uptime_seconds)}</span>
            </div>
            <div class="metric-chip">
              <span class="metric-chip-label">CPU Load</span>
              <span class="metric-chip-val">${escapeHtml(load)}</span>
            </div>
            <div class="metric-chip">
              <span class="metric-chip-label">Клиенты</span>
              <span class="metric-chip-val">${r.clients_count || 0} онлайн</span>
            </div>
          </div>

          <div>
            <div class="list-item-row" style="font-size: 12px;">
              <span class="item-meta">Память (RAM)</span>
              <span><strong>${formatBytesMB(mem.used_bytes)}</strong> / ${formatBytesMB(mem.total_bytes)} (${mem.percent || 0}%)</span>
            </div>
            <div class="progress-bar-wrap">
              <div class="progress-bar-fill" style="width: ${Math.min(100, mem.percent || 0)}%"></div>
            </div>
          </div>
        </div>
      `;
    })
    .join("");

  container.querySelectorAll("[data-reboot-router]").forEach((btn) => {
    btn.onclick = async () => {
      const rname = btn.dataset.rebootRouter;
      const confirmed = await askConfirm(
        `Перезагрузить ${rname}?`,
        `Роутер ${rname} будет перезагружен. Соединение Wi-Fi и интернет временно прервутся на 1–2 минуты.`
      );
      if (!confirmed) return;
      if (state.serverless) {
        sendServerlessCommand({ action: "router_reboot", router: rname });
        return;
      }
      haptic("heavy");
      btn.disabled = true;
      try {
        const res = await apiCall("/api/routers/reboot", {
          method: "POST",
          body: { router: rname },
        });
        haptic("success");
        showToast(res.message || `Перезагрузка ${rname} запущена`);
      } catch (err) {
        haptic("error");
        showToast(err.message);
      } finally {
        btn.disabled = false;
      }
    };
  });
}

export function renderWolSection() {
  const container = $("wol-hosts-list");
  if (!state.wolHosts.length) {
    container.innerHTML = `<div class="item-meta">Нет хостов в wake_on_lan_hosts (settings.yaml)</div>`;
    return;
  }

  container.innerHTML = state.wolHosts
    .map((h) => {
      const statusBadge = h.online
        ? `<span class="status-badge status-on">🟢 В сети${h.detected_ip ? " (" + escapeHtml(h.detected_ip) + ")" : ""}</span>`
        : `<span class="status-badge status-off">⚪ Спит / Офлайн</span>`;
      return `
        <div class="list-item">
          <div class="list-item-row">
            <div>
              <div class="item-title">
                🖥️ ${escapeHtml(h.name)}
                ${statusBadge}
              </div>
              <div class="item-meta">MAC: <code>${escapeHtml(h.mac || "не задан")}</code></div>
            </div>
            <button class="btn btn-sm btn-primary" data-wol-host="${escapeHtml(h.name)}">
              ⚡ Разбудить
            </button>
          </div>
        </div>
      `;
    })
    .join("");

  container.querySelectorAll("[data-wol-host]").forEach((btn) => {
    btn.onclick = async () => {
      const host = btn.dataset.wolHost;
      if (state.serverless) {
        sendServerlessCommand({ action: "wol_wake", host });
        return;
      }
      haptic("medium");
      btn.disabled = true;
      try {
        const res = await apiCall("/api/wol/wake", {
          method: "POST",
          body: { host },
        });
        haptic("success");
        showToast(res.message || `WOL отправлен на ${host}`);
      } catch (err) {
        haptic("error");
        showToast(err.message);
      } finally {
        btn.disabled = false;
      }
    };
  });
}

export function renderUnifi() {
  const u = state.unifi;
  const wlansCard = $("network-unifi-wlans-card");
  const devsCard = $("network-unifi-devices-card");
  const wlansEl = $("unifi-wlans-list");
  const devsEl = $("unifi-devices-list");

  if (!u || !u.configured) {
    if (wlansCard) wlansCard.hidden = true;
    if (devsCard) devsCard.hidden = true;
    return;
  }

  if (wlansCard) wlansCard.hidden = false;
  if (devsCard) devsCard.hidden = false;

  if (!u.ok) {
    const errMsg = escapeHtml(u.error || "Ошибка подключения к UniFi Controller");
    wlansEl.innerHTML = `<div class="item-meta">⚠️ ${errMsg}</div>`;
    devsEl.innerHTML = `<div class="item-meta">⚠️ ${errMsg}</div>`;
    return;
  }

  // 1. Render UniFi WLANs
  const wlans = u.wlans || [];
  $("unifi-wlans-subtitle").textContent = `Активно ${wlans.filter((w) => w.enabled).length} из ${wlans.length} SSID`;
  if (!wlans.length) {
    wlansEl.innerHTML = `<div class="item-meta">Wi-Fi сети в UniFi не найдены</div>`;
  } else {
    wlansEl.innerHTML = wlans
      .map(
        (w) => `
        <div class="list-item">
          <div class="list-item-row">
            <div>
              <div class="item-title">
                📶 ${escapeHtml(w.name)}
                <span class="status-badge ${w.enabled ? "status-on" : "status-off"}">
                  ${w.enabled ? "Вкл" : "Выкл"}
                </span>
                ${w.is_guest ? `<span class="status-badge status-neutral">Guest</span>` : ""}
              </div>
              <div class="item-meta">Диапазон: ${escapeHtml(w.band)} • Защита: ${escapeHtml(w.security)}</div>
            </div>
            <button class="btn btn-sm ${w.enabled ? "btn-secondary" : "btn-success"}"
              data-u-wlan="${escapeHtml(w.id)}"
              data-u-wlan-name="${escapeHtml(w.name)}"
              data-u-enabled="${w.enabled ? "false" : "true"}">
              ${w.enabled ? "Выключить" : "Включить"}
            </button>
          </div>
        </div>
      `
      )
      .join("");

    wlansEl.querySelectorAll("[data-u-wlan]").forEach((btn) => {
      btn.onclick = () =>
        dispatchAction({
          action: "unifi_wlan_toggle",
          wlan_id: btn.dataset.uWlan,
          name: btn.dataset.uWlanName,
          enabled: btn.dataset.uEnabled === "true",
        });
    });
  }

  // 2. Render UniFi APs & Switches
  if (u.devices === undefined) {
    devsEl.innerHTML = `<div class="item-meta">⏳ Загрузка точек доступа и свитчей...</div>`;
    return;
  }

  const devs = u.devices || [];
  if (!devs.length) {
    devsEl.innerHTML = `<div class="item-meta">Точки доступа и свитчи не найдены</div>`;
    return;
  }

  devsEl.innerHTML = devs
    .map((d) => {
      const nextLed = d.led_override === "off" ? "on" : "off";
      const ledLabel = d.led_override === "off" ? "💡 Вкл LED" : "🌑 Выкл LED";
      const poeHtml =
        d.poe_ports && d.poe_ports.length > 0
          ? `
          <div class="divider" style="margin:8px 0;"></div>
          <div class="sub-label">PoE-порты</div>
          <div class="stack-list">
            ${d.poe_ports
              .map(
                (p) => `
              <div class="client-row">
                <div>
                  <div style="font-weight:600;font-size:13px;">
                    🔌 #${p.port_idx} ${escapeHtml(p.name)}
                  </div>
                  <div class="item-meta">
                    ${p.up ? "🟢 Активен" : "⚪ Не подключен"} • Потребление: <strong>${p.poe_power_w} W</strong>
                  </div>
                </div>
                <button class="btn btn-sm btn-warning-soft"
                  data-poe-mac="${escapeHtml(d.mac)}"
                  data-poe-port="${p.port_idx}"
                  data-poe-name="${escapeHtml(p.name)}">
                  ⚡ PoE Reset
                </button>
              </div>
            `
              )
              .join("")}
          </div>
        `
          : "";

      return `
        <div class="list-item">
          <div class="list-item-row">
            <div>
              <div class="item-title">
                🛸 ${escapeHtml(d.name)}
                <span class="status-badge ${d.online ? "status-on" : "status-err"}">
                  ${d.online ? "Онлайн" : "Офлайн"}
                </span>
              </div>
              <div class="item-meta">
                ${escapeHtml(d.model)} • v${escapeHtml(d.version)} • ${escapeHtml(d.ip)}
              </div>
            </div>
            <div style="display:flex;gap:6px;">
              ${
                d.id
                  ? `<button class="btn btn-sm btn-secondary"
                      data-u-led-id="${escapeHtml(d.id)}"
                      data-u-led-mode="${nextLed}"
                      data-u-led-name="${escapeHtml(d.name)}">${ledLabel}</button>`
                  : ""
              }
              <button class="btn btn-sm btn-danger-soft"
                data-u-restart-mac="${escapeHtml(d.mac)}"
                data-u-restart-name="${escapeHtml(d.name)}">
                🔄 Ребут
              </button>
            </div>
          </div>

          <div class="metrics-grid">
            <div class="metric-chip">
              <span class="metric-chip-label">Uptime</span>
              <span class="metric-chip-val">${formatUptime(d.uptime_seconds)}</span>
            </div>
            <div class="metric-chip">
              <span class="metric-chip-label">CPU / RAM</span>
              <span class="metric-chip-val">${d.cpu_percent || 0}% / ${d.mem_percent || 0}%</span>
            </div>
            <div class="metric-chip">
              <span class="metric-chip-label">Клиенты</span>
              <span class="metric-chip-val">${d.num_sta || 0}</span>
            </div>
          </div>
          ${poeHtml}
        </div>
      `;
    })
    .join("");

  devsEl.querySelectorAll("[data-u-led-id]").forEach((btn) => {
    btn.onclick = () =>
      dispatchAction({
        action: "unifi_device_led",
        device_id: btn.dataset.uLedId,
        mode: btn.dataset.uLedMode,
        name: btn.dataset.uLedName,
      });
  });

  devsEl.querySelectorAll("[data-u-restart-mac]").forEach((btn) => {
    btn.onclick = async () => {
      const dname = btn.dataset.uRestartName;
      const ok = await askConfirm(
        `Перезагрузить ${dname}?`,
        `Точка доступа / устройство UniFi «${dname}» будет перезагружено.`
      );
      if (!ok) return;
      dispatchAction({
        action: "unifi_device_restart",
        mac: btn.dataset.uRestartMac,
        name: dname,
      });
    };
  });

  devsEl.querySelectorAll("[data-poe-mac]").forEach((btn) => {
    btn.onclick = async () => {
      const pname = btn.dataset.poeName;
      const ok = await askConfirm(
        `Сбросить питание PoE (${pname})?`,
        `Питание на порту #${btn.dataset.poePort} (${pname}) будет кратковременно отключено и включено заново.`
      );
      if (!ok) return;
      dispatchAction({
        action: "unifi_poe_cycle",
        mac: btn.dataset.poeMac,
        port_idx: Number(btn.dataset.poePort),
        name: pname,
      });
    };
  });
}
