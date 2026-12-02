import asyncio
import copy
import json
import unittest

from tests._stubs import install_missing_stubs

install_missing_stubs()

from rpc_bridge import (
    MAX_RPC_REPLY_BYTES,
    ServerlessRpcBridge,
    build_bounded_rpc_reply,
    decrypt_rpc_gzip_bytes,
    decrypt_rpc_packet,
    derive_rpc_credentials,
    encrypt_rpc_gzip_bytes,
    encrypt_rpc_packet,
)


class TestRpcBridge(unittest.TestCase):
    def setUp(self):
        self.bot_token = "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11"
        self.creds = derive_rpc_credentials(self.bot_token)

    def test_e1_and_e2_roundtrip(self):
        payload = json.dumps({"action": "wifi_toggle", "mode": "on"})
        pkt1 = encrypt_rpc_packet(payload, self.creds["key"])
        self.assertTrue(pkt1.startswith("e1."))
        self.assertEqual(decrypt_rpc_packet(pkt1, self.creds["key"]), payload)
        self.assertIsNone(decrypt_rpc_packet(pkt1, "wrong_key"))

        raw_bytes = json.dumps({"ok": True, "msg": "Привет"}).encode("utf-8")
        pkt2 = encrypt_rpc_gzip_bytes(raw_bytes, self.creds["key"])
        self.assertTrue(pkt2.startswith("e2."))
        self.assertEqual(decrypt_rpc_gzip_bytes(pkt2, self.creds["key"]), raw_bytes)
        self.assertIsNone(decrypt_rpc_gzip_bytes(pkt2, "wrong_key"))

    def test_bounded_reply_pops_devices_key_and_enforces_hard_cap(self):
        heavy_resp = {
            "ok": True,
            "message": "OK",
            "snapshot": {
                "serverless": True,
                "ts": 1700000000,
                "wifi": {"enabled": False, "routers": [{"name": "r0", "ok": True, "interfaces": [{"s": "1"}]}]},
                "unifi": {
                    "configured": True,
                    "ok": True,
                    "wlans": [{"id": "w1", "name": "Home"}],
                    "devices": [
                        {"id": f"d{i}", "name": f"AP-{i}-" + ("X" * 40), "mac": f"aa:bb:cc:dd:ee:{i:02x}", "poe_ports": [{"port_idx": 1}]}
                        for i in range(60)
                    ],
                },
                "dtek": {
                    "configured": True,
                    "ok": True,
                    "recent_users": [{"user_id": i, "first_name": f"User-{i}-" + ("Y" * 40)} for i in range(15)],
                    "cache": [{"region": "dnipro", "source": "yasno"}],
                },
                "admin_users": [{"user_id": i} for i in range(10)],
            },
        }
        orig = copy.deepcopy(heavy_resp)
        # Budget 450 forces all devices to be popped before fitting, verifying key removal (never empty [])
        pkt = build_bounded_rpc_reply(heavy_resp, self.creds["key"], use_v2=True, max_bytes=450)
        self.assertEqual(heavy_resp, orig)
        self.assertLessEqual(len(pkt.encode("utf-8")), 450)
        dec = json.loads(decrypt_rpc_gzip_bytes(pkt, self.creds["key"]).decode("utf-8"))
        # If unifi remained and devices didn't fit, 'devices' key must be absent (never empty [])
        if "snapshot" in dec and "unifi" in dec["snapshot"]:
            self.assertNotIn("devices", dec["snapshot"]["unifi"])

        # Huge message fallback also respects hard byte limit
        huge_msg_resp = {"ok": True, "message": "A" * 8000, "snapshot": {"wifi": {"enabled": True}}}
        pkt_small = build_bounded_rpc_reply(huge_msg_resp, self.creds["key"], use_v2=True, max_bytes=600)
        self.assertLessEqual(len(pkt_small.encode("utf-8")), 600)
        self.assertLessEqual(len(build_bounded_rpc_reply(heavy_resp, self.creds["key"], use_v2=True).encode("utf-8")), MAX_RPC_REPLY_BYTES)


class TestRpcBridgeAsyncLifecycle(unittest.IsolatedAsyncioTestCase):
    async def test_bad_req_version_and_stop_cleanup(self):
        bot_token = "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11"
        loop = asyncio.get_running_loop()

        async def _handler(req):
            return {"ok": True, "message": "pong"}

        bridge = ServerlessRpcBridge(bot_token=bot_token, loop=loop, handle_rpc_async=_handler)
        posted = []
        bridge._post_reply = lambda url, data: posted.append((url, data))
        await bridge._process_and_reply("abc123", {"v": "not_an_int", "action": "get_state"})
        self.assertEqual(len(posted), 1)
        self.assertTrue(posted[0][1].startswith(b"e1."))
        bridge.stop()


if __name__ == "__main__":
    unittest.main()
