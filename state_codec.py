import asyncio
import base64
import gzip
import hashlib
import hmac
import json
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Any, Optional

from adguard_client import AdGuardClient
from ats_client import AtsClient
from auth import AccessManager
from dtek_client import DtekClient
from ecoflow_client import EcoflowClient
from openwrt_client import OpenWrtClient
from unifi_client import UniFiClient


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def encode_state_token(payload: Dict[str, Any]) -> str:
    """
    Serialize state dict into a compact token for URL hash (#state=...).
    Uses gzip compression ('z.<b64url>') if it shrinks the payload, otherwise plain ('j.<b64url>').
    Because it is placed in the URL fragment (#), browser never sends it to GitHub Pages servers.
    """
    raw_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    compressed = gzip.compress(raw_json, compresslevel=9)
    if len(compressed) < len(raw_json):
        return "z." + _b64url_encode(compressed)
    return "j." + _b64url_encode(raw_json)


def decode_state_token(token: str) -> Dict[str, Any]:
    """Decode a 'z.<b64url>' or 'j.<b64url>' state token (used for testing & verification)."""
    if token.startswith("z."):
        raw = gzip.decompress(_b64url_decode(token[2:]))
        return json.loads(raw.decode("utf-8"))
    if token.startswith("j."):
        raw = _b64url_decode(token[2:])
        return json.loads(raw.decode("utf-8"))
    raise ValueError("Unsupported state token prefix")


def sign_action_token(action_payload: Dict[str, Any], bot_token: str) -> str:
    """Create a short HMAC-signed token for /start deep-link fallback."""
    data = dict(action_payload)
    data["ts"] = int(time.time())
    raw = json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = _b64url_encode(raw)
    sig = hmac.new(bot_token.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()[:16]
    return f"{b64}.{sig}"


def verify_action_token(token: str, bot_token: str, max_age_sec: int = 3600) -> Optional[Dict[str, Any]]:
    """Verify HMAC-signed action token from /start deep-link."""
    if "." not in token:
        return None
    b64, sig = token.rsplit(".", 1)
    expected = hmac.new(bot_token.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()[:16]
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        data = json.loads(_b64url_decode(b64).decode("utf-8"))
        ts = int(data.get("ts") or 0)
        if max_age_sec > 0 and abs(time.time() - ts) > max_age_sec:
            return None
        return data
    except Exception:
        return None


async def build_serverless_snapshot(
    user_id: int,
    first_name: str,
    username: str,
    access: AccessManager,
    router_clients: Dict[str, OpenWrtClient],
    adguard: Optional[AdGuardClient],
    wol_hosts: Dict[str, Dict[str, str]],
    executor: ThreadPoolExecutor,
    bot_username: str = "",
    unifi: Optional[UniFiClient] = None,
    dtek: Optional[DtekClient] = None,
    ats: Optional[AtsClient] = None,
    ecoflow: Optional[EcoflowClient] = None,
    rpc_creds: Optional[Dict[str, str]] = None,
    scope: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Collect live status from OpenWrt routers and AdGuard Home locally on the router
    to embed into the serverless Mini App URL hash (#state=...).
    Strictly filters included data by the user's role ('user' vs 'admin').
    """
    loop = asyncio.get_running_loop()

    async def run_blocking(func, *args):
        return await loop.run_in_executor(executor, lambda: func(*args))

    role = access.get_role(user_id)
    is_admin = role == "admin"
    is_authorized = role in ("admin", "user")

    snapshot: Dict[str, Any] = {
        "serverless": True,
        "ts": int(time.time()),
        "bot_username": bot_username,
        "user": {
            "user_id": user_id,
            "first_name": first_name,
            "last_name": "",
            "username": username,
            "role": role,
            "is_authorized": is_authorized,
            "is_admin": is_admin,
        },
    }

    if not is_authorized:
        return snapshot

    if rpc_creds:
        snapshot["rpc"] = rpc_creds
    if scope:
        snapshot["scope"] = scope

    # 1. Fetch Guest Wi-Fi & AdGuard status (for both 'user' and 'admin')
    routers_wifi: Dict[str, Any] = {}

    async def _fetch_wifi(rname: str, client: OpenWrtClient):
        try:
            st = await run_blocking(client.get_guest_wifi_status)
            routers_wifi[rname] = {"name": rname, "ok": True, **st}
        except Exception as e:
            routers_wifi[rname] = {
                "name": rname,
                "ok": False,
                "ip": client.cfg.ip,
                "enabled": False,
                "ssids": [],
                "interfaces": [],
                "error": str(e),
            }

    async def _fetch_ag():
        if adguard is None:
            return {"configured": False}
        try:
            st = await run_blocking(adguard.get_status)
            return {"configured": True, "ok": True, **st}
        except Exception as e:
            return {"configured": True, "ok": False, "enabled": False, "error": str(e)}

    async def _fetch_ats():
        if ats is None or not ats.cfg.enabled:
            return {"configured": False}
        return await run_blocking(ats.get_miniapp_snapshot, False, is_admin)

    async def _fetch_ecoflow():
        if ecoflow is None or not ecoflow.cfg.enabled:
            return {"configured": False}
        return await run_blocking(ecoflow.get_miniapp_snapshot, False)

    tasks = [_fetch_wifi(n, c) for n, c in router_clients.items()]
    ag_task = asyncio.create_task(_fetch_ag())
    ats_task = asyncio.create_task(_fetch_ats())
    ef_task = asyncio.create_task(_fetch_ecoflow())
    await asyncio.gather(*tasks)
    adguard_data = await ag_task
    ats_data = await ats_task
    ecoflow_data = await ef_task

    ordered_wifi = [routers_wifi[k] for k in sorted(routers_wifi.keys())]
    any_wifi_on = any(r.get("enabled") for r in ordered_wifi if r.get("ok"))
    ssids = []
    for r in ordered_wifi:
        for s in r.get("ssids", []):
            if s not in ssids:
                ssids.append(s)

    snapshot["wifi"] = {
        "enabled": any_wifi_on,
        "ssids": ssids,
        "routers": ordered_wifi,
    }
    snapshot["adguard"] = adguard_data
    snapshot["ats"] = ats_data
    snapshot["ecoflow"] = ecoflow_data

    # 1b. If UniFi is configured and user is not admin OR only home-scoped snapshot is requested,
    # fetch only WLANs (1 lightweight HTTP call) instead of full devices + clients scan
    if unifi is not None and (not is_admin or scope == "home"):
        try:
            all_wlans = await run_blocking(unifi.get_wlans)
            owrt_ssids_low = {s.lower() for s in ssids}
            updated_wlans = []
            for w in all_wlans:
                wc = dict(w)
                if wc.get("is_guest") or wc.get("name", "").lower() in owrt_ssids_low:
                    wc["is_guest"] = True
                if is_admin or wc.get("is_guest"):
                    updated_wlans.append(wc)
            snapshot["unifi"] = {"configured": True, "ok": True, "wlans": updated_wlans}
        except Exception as e:
            snapshot["unifi"] = {"configured": True, "ok": False, "error": str(e), "wlans": []}

    # 2. If Admin (and full snapshot requested), collect router metrics, WOL status, connected clients (merged with UniFi telemetry), UniFi APs/WLANs, and whitelist users
    if is_admin and scope != "home":
        routers_metrics: Dict[str, Any] = {}
        clients_by_mac: Dict[str, Dict[str, Any]] = {}

        async def _fetch_router_admin(rname: str, client: OpenWrtClient):
            try:
                metrics, clients = await asyncio.gather(
                    run_blocking(client.get_system_metrics),
                    run_blocking(client.get_connected_clients),
                )
                routers_metrics[rname] = {
                    "name": rname,
                    "ok": True,
                    "clients_count": sum(1 for c in clients if c.get("online")),
                    **metrics,
                }
                for c in clients:
                    mac = c["mac"].lower()
                    existing = clients_by_mac.get(mac)
                    if not existing or (c["online"] and not existing["online"]):
                        clients_by_mac[mac] = {
                            "hostname": c["hostname"],
                            "ip": c["ip"],
                            "mac": mac,
                            "online": c["online"],
                            "blocked": bool(c.get("blocked", False)),
                            "router": rname,
                        }
            except Exception as e:
                routers_metrics[rname] = {
                    "name": rname,
                    "ok": False,
                    "ip": client.cfg.ip,
                    "error": str(e),
                }

        async def _fetch_unifi_admin():
            if unifi is None:
                return {"configured": False}
            try:
                ov = await run_blocking(unifi.get_overview)
                return {"configured": True, "ok": True, **(ov or {})}
            except Exception as e:
                return {"configured": True, "ok": False, "error": str(e)}

        async def _fetch_dtek_admin():
            if dtek is None or not dtek.cfg.enabled:
                return {"configured": False}
            # If neither explicit path nor auto-discovered DB exists, hide tab unless db_path was explicitly configured
            if not dtek.cfg.db_path and not dtek.is_available():
                return {"configured": False}
            try:
                st = await run_blocking(dtek.get_stats)
                return {"configured": True, "ok": True, **(st or {})}
            except Exception as e:
                return {"configured": True, "ok": False, "error": str(e)}

        unifi_task = asyncio.create_task(_fetch_unifi_admin())
        dtek_task = asyncio.create_task(_fetch_dtek_admin())
        await asyncio.gather(*[_fetch_router_admin(n, c) for n, c in router_clients.items()])
        unifi_ov = await unifi_task
        dtek_ov = await dtek_task
        snapshot["dtek"] = dtek_ov

        # Mark any UniFi WLAN matching an OpenWrt guest SSID as is_guest=True
        owrt_ssids_low = {s.lower() for s in ssids}
        if isinstance(unifi_ov, dict) and isinstance(unifi_ov.get("wlans"), list):
            for w in unifi_ov["wlans"]:
                if isinstance(w, dict) and w.get("name", "").lower() in owrt_ssids_low:
                    w["is_guest"] = True

        # Merge UniFi active clients telemetry (SSID, AP name, signal dBm) into OpenWrt clients_by_mac
        unifi_clients = (
            unifi_ov.pop("clients", [])
            if isinstance(unifi_ov, dict)
            else []
        ) or []
        for uc in unifi_clients:
            if not isinstance(uc, dict):
                continue
            mac = str(uc.get("mac") or "").lower()
            if not mac:
                continue
            existing = clients_by_mac.get(mac)
            if existing:
                existing["online"] = True
                # If OpenWrt only had MAC/IP as hostname and UniFi has a friendly name, use it
                u_host = str(uc.get("hostname") or "")
                if (
                    existing["hostname"] in (mac, existing["ip"], "Unknown device", "Static IP device")
                    and u_host
                    and u_host.lower() != mac
                ):
                    existing["hostname"] = u_host
                if not uc.get("is_wired"):
                    existing["essid"] = uc.get("essid") or ""
                    existing["ap_name"] = uc.get("ap_name") or ""
                    existing["signal_dbm"] = uc.get("signal_dbm") if uc.get("signal_dbm") is not None else uc.get("signal")
            else:
                clients_by_mac[mac] = {
                    "hostname": str(uc.get("hostname") or mac),
                    "ip": str(uc.get("ip") or "—"),
                    "mac": mac,
                    "online": True,
                    "blocked": False,
                    "router": "unifi",
                    "essid": uc.get("essid") or "" if not uc.get("is_wired") else "",
                    "ap_name": uc.get("ap_name") or "" if not uc.get("is_wired") else "",
                    "signal_dbm": (uc.get("signal_dbm") if uc.get("signal_dbm") is not None else uc.get("signal")) if not uc.get("is_wired") else None,
                }

        snapshot["unifi"] = unifi_ov

        all_clients = sorted(
            clients_by_mac.values(),
            key=lambda c: (not c.get("online", False), c.get("hostname", "").lower()),
        )

        wol_list = []
        for hname in sorted((wol_hosts or {}).keys()):
            hcfg = wol_hosts[hname] or {}
            mac = (hcfg.get("mac") or "").strip().lower()
            matched = clients_by_mac.get(mac) if mac else None
            wol_list.append({
                "name": hname,
                "mac": mac,
                "online": bool(matched and matched.get("online")),
                "detected_ip": matched.get("ip") if matched else None,
            })

        snapshot["routers"] = [routers_metrics[k] for k in sorted(routers_metrics.keys())]
        snapshot["wol_hosts"] = wol_list
        snapshot["admin_users"] = access.list_users()

    return snapshot


def _short_ts(val: Any) -> str:
    """Compact ISO timestamps like '2026-12-01 18:20:45' -> '12-01 18:20' for tight URL budgets."""
    s = str(val or "")
    if len(s) >= 16 and s[:2] == "20" and s[4] == "-":
        return s[5:16]
    return s[:16]


def encode_combined_snapshot_with_budget(
    snapshot: Dict[str, Any],
    max_len: int = 1950,
) -> str:
    """
    Encode the complete combined snapshot (Home, Network & WOL, DTEK, Admin) into a single
    URL state token under max_len chars while preserving DTEK users, cache, and action stats.
    """
    snap_copy = dict(snapshot)

    # Step 0: Lossless cleanup of fields unused by the Mini App UI (never mutates snapshot)
    if isinstance(snap_copy.get("wifi"), dict) and snap_copy["wifi"].get("routers"):
        snap_copy["wifi"] = {
            **snap_copy["wifi"],
            "routers": [
                {k: r[k] for k in ("name", "ok", "enabled", "error") if k in r and r[k] is not None}
                for r in snap_copy["wifi"]["routers"]
            ],
        }
    if isinstance(snap_copy.get("ats"), dict) and snap_copy["ats"].get("ok"):
        a_copy = {k: v for k, v in snap_copy["ats"].items() if k != "ats_ip"}
        if isinstance(a_copy.get("phases"), list):
            a_copy["phases"] = [
                {k: v for k, v in ph.items() if k != "ip"}
                for ph in a_copy["phases"]
            ]
        snap_copy["ats"] = a_copy
    if isinstance(snap_copy.get("ecoflow"), dict):
        snap_copy["ecoflow"] = {k: v for k, v in snap_copy["ecoflow"].items() if k != "checked_ts"}
    if isinstance(snap_copy.get("adguard"), dict) and snap_copy["adguard"].get("enabled"):
        snap_copy["adguard"] = {
            k: v for k, v in snap_copy["adguard"].items() if k != "disabled_duration_ms"
        }
    if isinstance(snap_copy.get("routers"), list):
        clean_routers = []
        for r in snap_copy["routers"]:
            rc = {k: v for k, v in r.items() if k != "kernel"}
            if isinstance(rc.get("memory"), dict):
                rc["memory"] = {k: v for k, v in rc["memory"].items() if k != "available_bytes"}
            clean_routers.append(rc)
        snap_copy["routers"] = clean_routers

    clients = list(snap_copy.get("clients") or [])
    token = encode_state_token(snap_copy)

    # Step 1: Strip PoE port details from UniFi devices first
    if len(token) > max_len and isinstance(snap_copy.get("unifi"), dict):
        u_copy = dict(snap_copy["unifi"])
        if u_copy.get("devices"):
            u_copy["devices"] = [{**d, "poe_ports": []} for d in u_copy["devices"]]
            snap_copy["unifi"] = u_copy
            token = encode_state_token(snap_copy)

    # Step 2: Defer heavy unifi.devices to background RPC before cutting DTEK data
    if len(token) > max_len and isinstance(snap_copy.get("unifi"), dict) and "devices" in snap_copy["unifi"]:
        u_copy = dict(snap_copy["unifi"])
        u_copy.pop("devices", None)
        snap_copy["unifi"] = u_copy
        token = encode_state_token(snap_copy)

    # Step 3: Compact DTEK timestamps & cap top lists while preserving unique_users, last_24h, cache, and 10 users
    if len(token) > max_len and isinstance(snap_copy.get("dtek"), dict) and snap_copy["dtek"].get("configured"):
        d_copy = dict(snap_copy["dtek"])
        if isinstance(d_copy.get("clicks"), dict):
            d_copy["clicks"] = {
                **d_copy["clicks"],
                "top_actions": [
                    {
                        "action": a.get("action"),
                        "event_type": a.get("event_type", ""),
                        "total": a.get("total", 0),
                        "last_24h": a.get("last_24h", 0),
                        "unique_users": a.get("unique_users", 0),
                    }
                    for a in (d_copy["clicks"].get("top_actions") or [])[:6]
                ],
            }
        if isinstance(d_copy.get("slots"), dict):
            d_copy["slots"] = {
                **d_copy["slots"],
                "top_queues": (d_copy["slots"].get("top_queues") or [])[:6],
            }
        if isinstance(d_copy.get("cache"), list):
            d_copy["cache"] = [
                {
                    "region": c.get("region"),
                    "emergency": bool(c.get("emergency")),
                    "source": c.get("source") or "",
                    "updated_at": _short_ts(c.get("updated_at")),
                }
                for c in d_copy["cache"]
            ]
        if isinstance(d_copy.get("recent_users"), list):
            d_copy["recent_users"] = [
                {
                    "user_id": u.get("user_id"),
                    "username": u.get("username") or "",
                    "first_name": (u.get("first_name") or "")[:20],
                    "active": bool(u.get("active", True)),
                    "slots": u.get("slots") or [],
                    "updated_at": _short_ts(u.get("updated_at")),
                    "clicks_total": u.get("clicks_total", 0),
                    "clicks_24h": u.get("clicks_24h", 0),
                }
                for u in d_copy["recent_users"][:10]
            ]
        snap_copy["dtek"] = d_copy
        token = encode_state_token(snap_copy)

    # Step 4: Keep only guest WLANs in initial URL token (full WLANs + devices load via RPC)
    if len(token) > max_len and isinstance(snap_copy.get("unifi"), dict) and snap_copy["unifi"].get("wlans"):
        snap_copy["unifi"] = {
            **snap_copy["unifi"],
            "wlans": [w for w in snap_copy["unifi"]["wlans"] if w.get("is_guest")],
        }
        token = encode_state_token(snap_copy)

    # Step 5: Defer admin_users to background RPC so all 10 DTEK users stay in initial URL
    if len(token) > max_len and "admin_users" in snap_copy:
        snap_copy.pop("admin_users", None)
        token = encode_state_token(snap_copy)

    # Step 6: Trim DTEK recent_users gradually down to 5 if still over budget
    if len(token) > max_len and isinstance(snap_copy.get("dtek"), dict) and isinstance(snap_copy["dtek"].get("recent_users"), list):
        r_users = list(snap_copy["dtek"]["recent_users"])
        while len(token) > max_len and len(r_users) > 5:
            r_users.pop()
            snap_copy["dtek"] = {**snap_copy["dtek"], "recent_users": r_users}
            token = encode_state_token(snap_copy)

    # Step 7: Extreme fallback if still over budget
    while len(token) > max_len and len(clients) > 2:
        clients = clients[: max(2, len(clients) // 2)]
        snap_copy["clients"] = clients
        token = encode_state_token(snap_copy)

    if len(token) > max_len and clients:
        snap_copy["clients"] = []
        token = encode_state_token(snap_copy)

    if len(token) > max_len and snap_copy.get("wol_hosts"):
        snap_copy["wol_hosts"] = []
        token = encode_state_token(snap_copy)

    if len(token) > max_len and isinstance(snap_copy.get("dtek"), dict) and snap_copy["dtek"].get("cache"):
        snap_copy["dtek"] = {**snap_copy["dtek"], "cache": []}
        token = encode_state_token(snap_copy)

    if len(token) > max_len and isinstance(snap_copy.get("dtek"), dict) and isinstance(snap_copy["dtek"].get("recent_users"), list):
        r_users = list(snap_copy["dtek"]["recent_users"])
        while len(token) > max_len and r_users:
            r_users.pop()
            snap_copy["dtek"] = {**snap_copy["dtek"], "recent_users": r_users}
            token = encode_state_token(snap_copy)

    _d = snap_copy.get("dtek")
    logging.getLogger("state_codec").info(
        "combined state token: %d chars (budget %d), dtek recent_users kept: %d",
        len(token), max_len, len((_d or {}).get("recent_users") or []) if isinstance(_d, dict) else 0,
    )
    return token


def _encode_network_with_budget(network_snap: Dict[str, Any], max_len: int = 750) -> str:
    """Encode the network tab snapshot, trimming the clients list if needed to stay under max_len chars."""
    clients = list(network_snap.get("clients") or [])
    token = encode_state_token(network_snap)
    while len(token) > max_len and len(clients) > 5:
        new_count = max(5, int(len(clients) * 0.7) - 1)
        clients = clients[:new_count]
        network_snap["clients"] = clients
        token = encode_state_token(network_snap)
    if len(token) > max_len and clients:
        network_snap["clients"] = []
        token = encode_state_token(network_snap)
    return token


def _encode_unifi_with_budget(unifi_snap: Dict[str, Any], max_len: int = 750) -> str:
    """Encode the UniFi tab snapshot, stripping poe_ports first before trimming clients so clients remain visible."""
    unifi_data = dict(unifi_snap.get("unifi") or {})
    unifi_snap["unifi"] = unifi_data
    clients = list(unifi_data.get("clients") or [])
    unifi_data["total_clients"] = len(clients)
    token = encode_state_token(unifi_snap)

    # Step 1: Strip poe_ports from devices FIRST if over budget (devices alone can be large)
    if len(token) > max_len and unifi_data.get("devices"):
        slim_devs = []
        for d in unifi_data["devices"]:
            dc = dict(d)
            dc["poe_ports"] = []
            slim_devs.append(dc)
        unifi_data["devices"] = slim_devs
        token = encode_state_token(unifi_snap)

    # Step 2: Trim clients list gradually while ALWAYS keeping at least 8 clients in the initial URL token
    while len(token) > max_len and len(clients) > 8:
        new_count = max(8, int(len(clients) * 0.7) - 1)
        clients = clients[:new_count]
        unifi_data["clients"] = clients
        token = encode_state_token(unifi_snap)

    return token


def split_snapshot_into_app_tokens(
    snapshot: Dict[str, Any],
    max_per_button_len: int = 750,
) -> Dict[str, str]:
    """
    Split a full serverless snapshot into compact per-app tokens ('home', 'network', 'unifi', 'admin')
    so that all 4 buttons together in Telegram's ReplyKeyboardMarkup stay strictly under 4 KB.
    """
    base: Dict[str, Any] = {
        "serverless": True,
        "ts": snapshot.get("ts", int(time.time())),
        "bot_username": snapshot.get("bot_username", ""),
        "user": snapshot.get("user", {}),
    }
    if snapshot.get("rpc"):
        base["rpc"] = snapshot["rpc"]

    # 1. Home token (OpenWrt Guest Wi-Fi + AdGuard + ATS Power + EcoFlow Delta2 + UniFi Guest WLANs)
    home_snap: Dict[str, Any] = {
        **base,
        "scope": "home",
        "wifi": snapshot.get("wifi"),
        "adguard": snapshot.get("adguard"),
        "ats": snapshot.get("ats"),
        "ecoflow": snapshot.get("ecoflow"),
    }
    unifi_raw = snapshot.get("unifi")
    if isinstance(unifi_raw, dict) and unifi_raw.get("configured"):
        guest_wlans = [w for w in (unifi_raw.get("wlans") or []) if w.get("is_guest")]
        if guest_wlans:
            home_snap["unifi"] = {"configured": True, "ok": True, "wlans": guest_wlans}

    tokens: Dict[str, str] = {
        "home": encode_state_token(home_snap),
    }

    is_admin = bool(snapshot.get("user", {}).get("is_admin"))
    if is_admin:
        # 2. Network & WOL token
        network_snap: Dict[str, Any] = {
            **base,
            "scope": "network",
            "routers": snapshot.get("routers") or [],
            "wol_hosts": snapshot.get("wol_hosts") or [],
            "clients": list(snapshot.get("clients") or []),
        }
        tokens["network"] = _encode_network_with_budget(network_snap, max_len=max_per_button_len)

        # 3. UniFi token
        if isinstance(unifi_raw, dict) and unifi_raw.get("configured"):
            unifi_snap: Dict[str, Any] = {
                **base,
                "scope": "unifi",
                "unifi": dict(unifi_raw),
            }
            tokens["unifi"] = _encode_unifi_with_budget(unifi_snap, max_len=max_per_button_len)

        # 4. Admin / Whitelist Users token
        admin_snap: Dict[str, Any] = {
            **base,
            "scope": "admin",
            "admin_users": snapshot.get("admin_users") or [],
        }
        tokens["admin"] = encode_state_token(admin_snap)

    return tokens
