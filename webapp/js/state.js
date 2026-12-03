export const tg =
  window.Telegram && window.Telegram.WebApp ? window.Telegram.WebApp : null;

export const state = {
  serverless: false,
  snapshotTs: 0,
  botUsername: "",
  user: null,
  availableApps: [],
  activeTab: "home",
  scopedApp: null,
  rpc: null,
  wifi: null,
  adguard: null,
  ats: null,
  ecoflow: null,
  adguardTimerInterval: null,
  adguardRemainingSec: 0,
  routers: [],
  wolHosts: [],
  unifi: null,
  dtek: null,
  atsNotify: null,
  adminUsers: [],
  adminUsersSyncFailed: false,
};

export const APP_META = {
  home: {
    icon: "🏠",
    title: "Домашний пульт",
    subtitle: "Питание, Wi-Fi и защита AdGuard Home",
  },
  network: {
    icon: "📡",
    title: "Сеть и WOL",
    subtitle: "Роутеры OpenWrt, WOL и UniFi Controller",
  },
  dtek: {
    icon: "⚡",
    title: "Статистика ДТЕК-бота",
    subtitle: "Пользователи, нажатия команд, очереди и кэш",
  },
  admin: {
    icon: "🔐",
    title: "Доступ и Система",
    subtitle: "Управление белым списком пользователей",
  },
};

export const REGION_LABELS = {
  kyiv: "🏙️ Киев (КЕМ)",
  "kyiv-region": "🏡 Киевская обл. (КРЕМ)",
  dnipro: "🏭 Днепр (ДНЕМ)",
  odesa: "⚓ Одесса (ОЕМ)",
};

export const $ = (id) => document.getElementById(id);

export function haptic(type = "light") {
  try {
    if (tg && tg.HapticFeedback) {
      if (type === "success" || type === "error" || type === "warning") {
        tg.HapticFeedback.notificationOccurred(type);
      } else {
        tg.HapticFeedback.impactOccurred(type);
      }
    }
  } catch (_) {}
}

let toastTimeout = null;
export function showToast(msg) {
  const el = $("toast");
  if (!el) return;
  el.textContent = msg;
  el.hidden = false;
  if (toastTimeout) clearTimeout(toastTimeout);
  toastTimeout = setTimeout(() => {
    el.hidden = true;
  }, 3200);
}

export function askConfirm(title, message) {
  return new Promise((resolve) => {
    const modal = $("confirm-modal");
    $("confirm-title").textContent = title;
    $("confirm-message").textContent = message;
    modal.hidden = false;

    const cleanup = (result) => {
      modal.hidden = true;
      $("confirm-cancel-btn").onclick = null;
      $("confirm-ok-btn").onclick = null;
      resolve(result);
    };

    $("confirm-cancel-btn").onclick = () => cleanup(false);
    $("confirm-ok-btn").onclick = () => cleanup(true);
  });
}

export function formatUptime(sec) {
  sec = Number(sec || 0);
  if (sec <= 0) return "—";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d}д ${h}ч`;
  if (h > 0) return `${h}ч ${m}м`;
  return `${m} мин`;
}

export function formatBytesMB(bytes) {
  const mb = Number(bytes || 0) / (1024 * 1024);
  return `${Math.round(mb)} МБ`;
}

export function formatCountdown(sec) {
  sec = Math.max(0, Math.floor(sec));
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return `${m}:${s < 10 ? "0" : ""}${s}`;
}

export function formatRemainMinutes(mins) {
  if (mins === null || mins === undefined || mins <= 0) return "—";
  const mTotal = Math.round(Number(mins));
  const h = Math.floor(mTotal / 60);
  const m = mTotal % 60;
  if (h >= 24) {
    const d = Math.floor(h / 24);
    return `${d}д ${h % 24}ч`;
  }
  if (h > 0) return `${h}ч ${m}м`;
  return `${m}м`;
}

export function formatSnapshotAge(ts) {
  if (!ts) return "";
  const diffSec = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  if (diffSec < 60) return "актуально (только что)";
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `снимок ${mins} мин назад`;
  const hours = Math.floor(mins / 60);
  return `снимок ${hours} ч назад`;
}

export function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}
