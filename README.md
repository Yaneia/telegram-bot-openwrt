# OpenWrt Control Bot & Serverless Telegram Mini App

Telegram Bot and static Telegram Mini App (`webapp/`) for managing and monitoring OpenWrt routers, AdGuard Home, UniFi OS / Network Controller, Wake-on-LAN hosts, TOMZN WiFi ATS (Source A/B + 3-phase smart breakers), EcoFlow Delta2, and DTEK Outage Tracker analytics.

## Architecture Overview

1. **Outbound-Only by Default (`webapp.enabled: false`)**: The router does not expose any inbound HTTP/HTTPS port to the Internet.
2. **Static Mini App Frontend (`webapp/`)**: Modular HTML/CSS/ES-module SPA (`webapp/index.html`, `webapp/styles.css`, `webapp/app.js`, `webapp/js/*.js`) deployed to GitHub Pages via [`.github/workflows/deploy-pages.yml`](file:///Users/stuzo/Files/my/telegram-bot-openwrt/.github/workflows/deploy-pages.yml).
3. **Compressed State Snapshots (`state_codec.py`)**: On `/start` or `🔄 Обновить пульт`, [`ControlPlane`](file:///Users/stuzo/Files/my/telegram-bot-openwrt/control_plane.py) aggregates role-filtered live status (`admin` vs `user`) and [`state_codec.py`](file:///Users/stuzo/Files/my/telegram-bot-openwrt/state_codec.py) encodes a budget-bounded snapshot token (`z.` gzip + base64url).
4. **Encrypted Background Relay RPC (`rpc_bridge.py`)**: [`ServerlessRpcBridge`](file:///Users/stuzo/Files/my/telegram-bot-openwrt/rpc_bridge.py) listens outbound on `ntfy.sh` for encrypted Mini App commands (`e1.` requests -> `e2.` gzip-compressed bounded `< 4 KB` replies) so clicks never close the Mini App or spam the Telegram chat.
5. **Unified Control Plane (`control_plane.py`) & Optional Local Server (`webapp_server.py`)**: Both Serverless RPC and Local Server Mode (`python3 main.py --webapp-only`) share the same RBAC, validation, audit logging (`AUDIT`), and snapshot logic via [`ControlPlane`](file:///Users/stuzo/Files/my/telegram-bot-openwrt/control_plane.py).

---

## Mini App Tabs

1. **🏠 Пульт (`home`)** *(Whitelisted `user` & `admin`)*
   - **Питание дома (АВР)** ([`ats_client.py`](file:///Users/stuzo/Files/my/telegram-bot-openwrt/ats_client.py)): TOMZN WiFi ATS (`Source A = DTEK` / `Source B = Управ. компания`), 3-phase voltage/current/power monitoring, and short admin Telegram transition alerts (mode, reason, previous mode duration; no per-phase stats). Alerts can additionally be sent by a different bot to any chat/topic via `ats.notify` (`bot_token`, `chat_id`, optional `thread_id`; or `ATS_NOTIFY_BOT_TOKEN`, `ATS_NOTIFY_CHAT_ID`, `ATS_NOTIFY_THREAD_ID` in `.env`).
   - **EcoFlow Delta2** ([`ecoflow_client.py`](file:///Users/stuzo/Files/my/telegram-bot-openwrt/ecoflow_client.py)): Battery SoC (main + extra battery), input/output watts, remaining time, and low-battery alerts via `go-ecoflow-exporter`.
   - **Гостевой Wi-Fi**: Unified status and toggles across OpenWrt guest interfaces (`wifinet5`, `wifinet6`) and UniFi Guest WLANs.
   - **AdGuard Home** ([`adguard_client.py`](file:///Users/stuzo/Files/my/telegram-bot-openwrt/adguard_client.py)): DNS filtering status, pause timer (`10m`, `30m`, `60m`), and query statistics.

2. **📡 Сеть и WOL (`network`)** *(Admin only)*
   - **Роутеры OpenWrt** ([`openwrt_client.py`](file:///Users/stuzo/Files/my/telegram-bot-openwrt/openwrt_client.py)): Uptime, CPU load, RAM usage, online client count, and confirmed reboot.
   - **Wake-on-LAN (WOL)**: Configured hosts with online/IP detection (via OpenWrt ARP/DHCP + UniFi telemetry) and 1-tap Magic Packet wake.
   - **UniFi Controller** ([`unifi_client.py`](file:///Users/stuzo/Files/my/telegram-bot-openwrt/unifi_client.py)): WLAN enable/disable toggles, AP/switch monitoring, status LED toggle, AP reboot, and PoE port power-cycling.

3. **⚡ ДТЕК (`dtek`)** *(Admin only, opt-in via `dtek.enabled: true`)*
   - **SQLite WAL Analytics** ([`dtek_client.py`](file:///Users/stuzo/Files/my/telegram-bot-openwrt/dtek_client.py)): Read-only stats for users, DAU/WAU, top commands/button clicks, popular queues, scraper cache status, and recent users (with `thread_id` when the `users` table has one).

4. **🔐 Доступ (`admin`)** *(Admin only)*
   - View your Telegram ID and manage authorized users in `whitelisted_users.txt` ([`auth.py`](file:///Users/stuzo/Files/my/telegram-bot-openwrt/auth.py)).

---

## Setup & Deployment

### Step 1: Publish Static Frontend
Push the repository to GitHub and enable **Settings → Pages → Build and deployment → GitHub Actions** so `./webapp` deploys via [`.github/workflows/deploy-pages.yml`](file:///Users/stuzo/Files/my/telegram-bot-openwrt/.github/workflows/deploy-pages.yml).

### Step 2: Configure `settings.yaml` (and optional `.env`)
Copy [`settings.yaml.example`](file:///Users/stuzo/Files/my/telegram-bot-openwrt/settings.yaml.example) to `settings.yaml` and set:
- `bot_token` and `admin_user_ids`
- `webapp.static_url` (your GitHub Pages / Cloudflare Pages URL)
- `routers`, and optional sections `adguard`, `unifi`, `dtek` (`enabled: true`), `wake_on_lan_hosts`, `ats` (can also load `ATS_IP`, `ATS_LOCAL_KEY`, `WITNESS_*` from `.env`), `ecoflow`, `logging` (rotating file log in `log/bot.log`, disable with `logging.enabled: false`; bot tokens are redacted).

Keep secrets private (`chmod 600 settings.yaml .env`) and never commit them.

### Step 3: Run on OpenWrt
```bash
pip install -r requirements.txt
python3 main.py
```

Or install the provided `procd` service script from [`init/procd/telegram-bot-openwrt`](file:///Users/stuzo/Files/my/telegram-bot-openwrt/init/procd/telegram-bot-openwrt).

> Run only **one** instance per bot token (either the procd service or a manual `python3 main.py`), otherwise Telegram returns `409 Conflict`.

### Logging
By default the bot also writes a rotating log to `log/bot.log` next to `settings.yaml` (1 MiB × 3 backups). Configure or disable it in the `logging:` section (`enabled`, `dir`, `level`, `max_bytes`, `backup_count`). Bot tokens in URLs are redacted. ATS alert delivery is logged per recipient (`Уведомление АВР отправлено ...` / `Не удалось отправить ...`), which helps to debug why an admin or the external chat did not receive an alert.

*(Optional local server / browser development mode)*:
```bash
TMA_DEV_MODE=1 python3 main.py --webapp-only
```

---

## Testing
```bash
python3 -m unittest discover -s tests -v
# or with pytest:
pytest -v
```

## License
MIT License — see [`LICENSE`](file:///Users/stuzo/Files/my/telegram-bot-openwrt/LICENSE).
