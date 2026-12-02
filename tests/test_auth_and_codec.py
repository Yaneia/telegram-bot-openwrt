import copy
import hashlib
import hmac
import json
import os
import tempfile
import time
import unittest
import urllib.parse

from tests._stubs import install_missing_stubs

install_missing_stubs()

from auth import AccessManager, verify_telegram_init_data
from codec_utils import (
    b64url_decode,
    b64url_encode,
    normalize_mac,
    parse_int,
    parse_verify_tls,
    sanitize_hostname,
    validate_safe_id,
)
from state_codec import (
    decode_state_token,
    encode_combined_snapshot_with_budget,
    encode_state_token,
    sign_action_token,
    verify_action_token,
)


def make_init_data(bot_token: str, user_dict: dict) -> str:
    params = {
        "auth_date": str(int(time.time())),
        "query_id": "AAHdF6IQAAAAAN0XohDhrOrc",
        "user": json.dumps(user_dict, separators=(",", ":")),
    }
    data_check_string = "\n".join(f"{k}={v}" for k, v in sorted(params.items()))
    secret_key = hmac.new(b"WebAppData", bot_token.encode(), hashlib.sha256).digest()
    sig = hmac.new(secret_key, data_check_string.encode(), hashlib.sha256).hexdigest()
    params["hash"] = sig
    return urllib.parse.urlencode(params)


class TestUtilsAuthAndCodec(unittest.TestCase):
    def test_parse_int_and_b64url(self):
        self.assertEqual(parse_int("42", min_val=1, max_val=100), 42)
        self.assertIsNone(parse_int(True, min_val=0))
        self.assertIsNone(parse_int("0", min_val=1))
        self.assertIsNone(parse_int("101", max_val=100))
        self.assertIsNone(parse_int("abc"))
        raw = b"\x00\xffhello-codec"
        self.assertEqual(b64url_decode(b64url_encode(raw)), raw)

    def test_sec02_mac_id_and_hostname_validators(self):
        self.assertEqual(normalize_mac("AA-BB-CC-DD-EE-FF"), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(normalize_mac("00:00:00:00:00:00"), "00:00:00:00:00:00")
        self.assertIsNone(normalize_mac("00:00:00:00:00:00", reject_zero=True))
        self.assertIsNone(normalize_mac("aa:bb:cc:dd:ee:ff'; reboot #"))
        self.assertIsNone(normalize_mac("not-a-mac"))
        self.assertEqual(validate_safe_id("abc_123-XYZ"), "abc_123-XYZ")
        self.assertIsNone(validate_safe_id("../self/sites"))
        self.assertIsNone(validate_safe_id("id;rm -rf /"))
        self.assertEqual(sanitize_hostname("My-PC'; $(reboot) `id`"), "My-PC reboot id")
        self.assertEqual(sanitize_hostname("a" * 100), "a" * 64)

        self.assertIs(parse_verify_tls(None, default=True), True)
        self.assertIs(parse_verify_tls(False), False)
        self.assertIs(parse_verify_tls("true"), True)
        self.assertIs(parse_verify_tls("0"), False)
        self.assertEqual(parse_verify_tls("/etc/ssl/certs/local-ca.pem"), "/etc/ssl/certs/local-ca.pem")

    def test_init_data_and_access_manager(self):
        bot_token = "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11"
        raw_init = make_init_data(bot_token, {"id": 2002, "first_name": "Alice"})
        parsed = verify_telegram_init_data(raw_init, bot_token)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["id"], 2002)
        self.assertIsNone(verify_telegram_init_data(raw_init, "wrong:token"))

        with tempfile.NamedTemporaryFile("w+", delete=False) as tf:
            tf.write("2002\n")
            wl_path = tf.name
        try:
            am = AccessManager(wl_path, admin_user_ids={1001})
            self.assertEqual(am.get_role(1001), "admin")
            self.assertEqual(am.get_role(2002), "user")
            self.assertEqual(am.get_role(9999), "unauthorized")
            am.add_user(3003)
            self.assertEqual(am.get_role(3003), "user")
            self.assertTrue(am.remove_user(3003))
            self.assertFalse(am.remove_user(3003))
        finally:
            os.unlink(wl_path)

    def test_action_token_roundtrip(self):
        bot_token = "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11"
        tok = sign_action_token({"action": "wifi_toggle", "mode": "off"}, bot_token, user_id=1001)
        data = verify_action_token(tok, bot_token, expected_user_id=1001)
        self.assertIsNotNone(data)
        self.assertEqual(data["action"], "wifi_toggle")
        self.assertEqual(data["uid"], 1001)
        self.assertIsNone(verify_action_token(tok, bot_token, expected_user_id=2002))
        self.assertIsNone(verify_action_token(tok + "tamper", bot_token, expected_user_id=1001))

        # Reject legacy 16-hex unsigned/unscoped or future-skewed / expired tokens
        legacy_b64 = b64url_encode(json.dumps({"action": "router_reboot", "ts": int(time.time())}).encode("utf-8"))
        legacy_sig = hmac.new(bot_token.encode("utf-8"), legacy_b64.encode("ascii"), hashlib.sha256).hexdigest()[:16]
        self.assertIsNone(verify_action_token(f"{legacy_b64}.{legacy_sig}", bot_token))

        future_b64 = b64url_encode(json.dumps({"action": "wifi_toggle", "uid": 1001, "ts": int(time.time()) + 120}).encode("utf-8"))
        future_sig = hmac.new(bot_token.encode("utf-8"), b"tma-action-v2:" + future_b64.encode("ascii"), hashlib.sha256).hexdigest()[:32]
        self.assertIsNone(verify_action_token(f"{future_b64}.{future_sig}", bot_token, expected_user_id=1001))

        old_b64 = b64url_encode(json.dumps({"action": "wifi_toggle", "uid": 1001, "ts": int(time.time()) - 400}).encode("utf-8"))
        old_sig = hmac.new(bot_token.encode("utf-8"), b"tma-action-v2:" + old_b64.encode("ascii"), hashlib.sha256).hexdigest()[:32]
        self.assertIsNone(verify_action_token(f"{old_b64}.{old_sig}", bot_token, max_age_sec=300, expected_user_id=1001))

    def test_combined_budget_preserves_dtek_and_does_not_mutate(self):
        snap = {
            "serverless": True,
            "ts": int(time.time()),
            "bot_username": "test_bot",
            "user": {"user_id": 1001, "first_name": "Root", "role": "admin", "is_authorized": True, "is_admin": True},
            "rpc": {"topic": "owrt_q_0123456789abcdef", "key": "0123456789abcdef0123"},
            "wifi": {"enabled": False, "ssids": ["Guest"], "routers": [{"name": "r0", "ok": True, "ip": "10.0.0.1", "enabled": False, "interfaces": [{"section": "w1"}]}]},
            "adguard": {"configured": True, "ok": True, "enabled": True, "version": "v0.107.52", "disabled_duration_ms": 0, "stats": {"dns_queries": 100, "blocked_filtering": 20, "blocked_percent": 20.0, "avg_processing_ms": 1.2}},
            "ats": {"configured": True, "ok": True, "source": "A", "state_code": "SOURCE_A", "since_ts": int(time.time()) - 300, "total_w": 1500, "ats_ip": "10.0.11.152", "phases": [{"label": "a", "online": True, "v": 232.0, "a": 6.5, "w": 1500, "ip": "10.0.11.153"}]},
            "ecoflow": {"configured": True, "ok": True, "name": "Delta2", "soc": 80.0, "main_soc": 80.0, "extra_soc": 80.0, "in_w": 0, "out_w": 100, "remain_min": 400, "temp_c": 26, "state": "discharging", "checked_ts": 999},
            "routers": [{"name": "r0", "ok": True, "ip": "10.0.0.1", "hostname": "OpenWrt", "model": "AX3000T", "version": "23.05", "kernel": "5.15", "clients_count": 5, "uptime_seconds": 5000, "load_avg": [0.1, 0.1, 0.1], "memory": {"total_bytes": 1000, "used_bytes": 400, "available_bytes": 600, "percent": 40.0}}],
            "wol_hosts": [{"name": "PC", "mac": "aa:bb:cc:dd:ee:01", "online": True, "detected_ip": "10.0.0.50"}],
            "unifi": {
                "configured": True,
                "ok": True,
                "wlans": [{"id": "660101010101010101010101", "name": "Guest", "enabled": False, "is_guest": True, "band": "both", "security": "wpapsk"}],
                "devices": [{"id": f"67000000000000000000000{i}", "name": f"AP-{i}", "model": "U6", "ip": f"10.0.0.{10+i}", "mac": f"aa:bb:cc:dd:ee:0{i}", "online": True, "uptime_seconds": 1000, "num_sta": 4, "cpu_percent": 5.0, "mem_percent": 30.0, "version": "6.6", "led_override": "on", "poe_ports": [{"port_idx": 1, "name": "P1", "up": True, "poe_power_w": 5.2}]} for i in range(4)],
            },
            "dtek": {
                "configured": True,
                "ok": True,
                "has_usage_events": True,
                "users": {"total": 10, "active": 10, "dau_24h": 6, "wau_7d": 7, "new_24h": 0, "new_7d": 2, "with_slots": 8, "dual_slot": 6},
                "clicks": {"total": 440, "last_24h": 60, "last_7d": 327, "top_actions": [{"action": "cb:refresh_schedule", "event_type": "callback", "total": 109, "last_24h": 18, "unique_users": 7}]},
                "slots": {"total": 14, "regions": [{"region": "dnipro", "slots": 14, "users": 8}], "top_queues": [{"region": "dnipro", "subgroup": "14.1", "subscribers": 5}]},
                "notifications": {"sent_total": 563, "sent_24h": 73, "sent_7d": 307},
                "cache": [{"region": "dnipro", "date": "2026-12-01", "emergency": False, "source": "yasno_api", "updated_at": "2026-12-01 18:20:11"}],
                "recent_users": [
                    {"user_id": 234567890 + i * 19381, "username": f"user_{i}", "first_name": f"Имя_{i}", "active": True, "updated_at": f"2026-12-01 18:{10+i:02d}:00", "slots": ["dnipro 14.1"], "clicks_total": 50 - i, "clicks_24h": 10 - i}
                    for i in range(10)
                ],
            },
            "admin_users": [{"user_id": 1001, "role": "admin", "is_config_admin": True, "in_whitelist_file": False}],
        }
        orig = copy.deepcopy(snap)
        tok = encode_combined_snapshot_with_budget(snap, max_len=1950)
        self.assertEqual(snap, orig)
        self.assertLessEqual(len(tok), 1950)
        dec = decode_state_token(tok)
        self.assertGreaterEqual(len(dec["dtek"]["recent_users"]), 5)
        self.assertEqual(len(dec["dtek"]["cache"]), 1)
        self.assertEqual(dec["dtek"]["clicks"]["top_actions"][0]["unique_users"], 7)

    def test_combined_budget_hard_cap_even_tiny_limit(self):
        snap = {
            "serverless": True,
            "ts": 1700000000,
            "user": {"user_id": 1001, "is_authorized": True, "is_admin": True},
            "rpc": {"topic": "t", "key": "k"},
            "dtek": {"configured": True, "ok": True, "recent_users": [{"user_id": i} for i in range(15)]},
            "routers": [{"name": f"r{i}", "ip": f"10.0.0.{i}"} for i in range(5)],
        }
        tok = encode_combined_snapshot_with_budget(snap, max_len=175)
        self.assertLessEqual(len(tok), 175)
        dec = decode_state_token(tok)
        self.assertNotIn("routers", dec)
        self.assertNotIn("dtek", dec)

        # Force final truncated skeleton fallback when non-compressible bot_username exceeds budget
        incompressible = "".join(
            hashlib.sha256(str(i).encode()).hexdigest()[:16] for i in range(12)
        )
        snap_tiny = {
            "serverless": True,
            "ts": 1700000000,
            "bot_username": incompressible,
            "user": {"user_id": 1001, "is_authorized": True, "is_admin": True},
            "wifi": {"enabled": True, "ssids": ["G"]},
        }
        tok2 = encode_combined_snapshot_with_budget(snap_tiny, max_len=160)
        self.assertLessEqual(len(tok2), 160)
        dec2 = decode_state_token(tok2)
        self.assertTrue(dec2["truncated"])


if __name__ == "__main__":
    unittest.main()
