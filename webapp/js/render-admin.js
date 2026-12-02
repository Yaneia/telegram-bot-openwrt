import { $, askConfirm, escapeHtml, haptic, showToast, state } from "./state.js";
import { apiCall, sendServerlessCommand } from "./transport.js";

export function renderAdmin() {
  if (state.user) {
    $("my-uid-text").textContent = state.user.user_id;
    const fullName = [state.user.first_name, state.user.last_name]
      .filter(Boolean)
      .join(" ");
    $("profile-name-subtitle").textContent =
      fullName + (state.user.username ? ` (@${state.user.username})` : "");
  }

  const listEl = $("admin-users-list");
  if (state.adminUsers === null) {
    if (state.adminUsersSyncFailed) {
      $("users-count-badge").textContent = "—";
      listEl.innerHTML = `<div class="item-meta">⚠️ Список не догружен (нет ответа от роутера). Нажмите 🔄 сверху для повтора.</div>`;
      return;
    }
    $("users-count-badge").textContent = "…";
    listEl.innerHTML = `<div class="item-meta">⏳ Загрузка белого списка...</div>`;
    return;
  }

  $("users-count-badge").textContent = `${state.adminUsers.length}`;
  if (!state.adminUsers.length) {
    listEl.innerHTML = `<div class="item-meta">Белый список пуст</div>`;
    return;
  }

  listEl.innerHTML = state.adminUsers
    .map((u) => {
      const isConfigAdmin = u.is_config_admin;
      const badge =
        u.role === "admin"
          ? `<span class="status-badge status-on">Admin</span>`
          : `<span class="status-badge status-neutral">User</span>`;
      const canRemove = u.in_whitelist_file;
      return `
        <div class="list-item">
          <div class="list-item-row">
            <div>
              <div class="item-title">
                <code>${escapeHtml(u.user_id)}</code>
                ${badge}
              </div>
              <div class="item-meta">
                ${isConfigAdmin ? "Задан в settings.yaml (admin_user_ids)" : "Белый список (whitelisted_users.txt)"}
              </div>
            </div>
            ${
              canRemove
                ? `<button class="btn btn-sm btn-danger-soft" data-remove-uid="${escapeHtml(u.user_id)}">Удалить</button>`
                : ""
            }
          </div>
        </div>
      `;
    })
    .join("");

  listEl.querySelectorAll("[data-remove-uid]").forEach((btn) => {
    btn.onclick = async () => {
      const uid = btn.dataset.removeUid;
      const ok = await askConfirm(
        "Удалить пользователя?",
        `Пользователь с ID ${uid} потеряет доступ к управлению гостевым Wi-Fi и AdGuard.`
      );
      if (!ok) return;
      if (state.serverless) {
        sendServerlessCommand({
          action: "user_remove",
          target_user_id: Number(uid),
          user_id: Number(uid),
        });
        return;
      }
      haptic("medium");
      try {
        const res = await apiCall("/api/admin/users", {
          method: "POST",
          body: { action: "remove", user_id: uid },
        });
        state.adminUsers = res.users || [];
        renderAdmin();
        showToast(res.message || "Пользователь удален");
      } catch (err) {
        showToast(err.message);
      }
    };
  });
}
