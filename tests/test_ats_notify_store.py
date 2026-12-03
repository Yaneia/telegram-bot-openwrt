import os
import tempfile
import unittest

from ats_notify_store import AtsNotifyStore, parse_channel


class AtsNotifyStoreTests(unittest.TestCase):
    def test_parse_channel(self):
        self.assertEqual(parse_channel("-1001234567890 42"), ("-1001234567890", 42))
        self.assertEqual(parse_channel("-1001234567890:42"), ("-1001234567890", 42))
        self.assertEqual(parse_channel("-1001234567890"), ("-1001234567890", None))
        self.assertEqual(parse_channel("@mychannel"), ("@mychannel", None))
        self.assertIsNone(parse_channel("abc"))
        self.assertIsNone(parse_channel("-100 0"))
        self.assertIsNone(parse_channel("1 2 3"))
        self.assertIsNone(parse_channel(""))

    def test_subscription_and_channels_persist(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ats_notify.json")
            store = AtsNotifyStore(path)
            self.assertTrue(store.is_subscribed(1))
            store.set_subscribed(1, False)
            self.assertTrue(store.add_channel("-100", 5))
            self.assertFalse(store.add_channel("-100", 5))

            again = AtsNotifyStore(path)
            self.assertFalse(again.is_subscribed(1))
            self.assertTrue(again.is_subscribed(2))
            self.assertEqual(again.list_channels(), [{"chat_id": "-100", "thread_id": 5}])
            again.set_subscribed(1, True)
            self.assertTrue(again.remove_channel(0))
            self.assertFalse(again.remove_channel(0))
            self.assertTrue(AtsNotifyStore(path).is_subscribed(1))
            self.assertEqual(AtsNotifyStore(path).list_channels(), [])


if __name__ == "__main__":
    unittest.main()


class AtsNotifyControlPlaneTests(unittest.IsolatedAsyncioTestCase):
    async def test_admin_actions_and_snapshot_section(self):
        from tests._stubs import install_missing_stubs

        install_missing_stubs()
        from ats_client import AtsConfig
        from auth import AccessManager
        from control_plane import ControlPlane

        class _Ats:
            cfg = AtsConfig(notify_bot_token="t", notify_chat_id="-100cfg", notify_thread_id=7)

        with tempfile.TemporaryDirectory() as d:
            wl = os.path.join(d, "wl.txt")
            open(wl, "w").write("2002\n")
            access = AccessManager(wl, admin_user_ids={1001})
            cp = ControlPlane(
                access=access,
                router_clients={},
                ats=_Ats(),
                ats_notify=AtsNotifyStore(os.path.join(d, "n.json")),
            )
            r = await cp.execute_command(1001, {"action": "ats_channel_add", "chat_id": "-100500", "thread_id": 9})
            self.assertTrue(r["ok"])
            r = await cp.execute_command(1001, {"action": "ats_channel_add", "chat_id": "-100500", "thread_id": 9})
            self.assertIn("уже", r["message"])
            r = await cp.execute_command(1001, {"action": "ats_notify_toggle"})
            self.assertTrue(r["ok"])
            sec = cp.ats_notify_section(1001)
            self.assertFalse(sec["sub"])
            self.assertTrue(sec["tok"])
            self.assertEqual(sec["ch"], [["-100cfg", 7, 1], ["-100500", 9, 0]])
            r = await cp.execute_command(2002, {"action": "ats_channel_del", "chat_id": "-100500", "thread_id": 9})
            self.assertEqual(r["status_code"], 403)
            r = await cp.execute_command(1001, {"action": "ats_channel_del", "chat_id": "-100500", "thread_id": 9})
            self.assertTrue(r["ok"])
            r = await cp.execute_command(1001, {"action": "ats_channel_add", "chat_id": "bad"})
            self.assertEqual(r["status_code"], 400)


class AtsStatePersistenceTests(unittest.TestCase):
    def test_mode_and_since_survive_restart(self):
        from tests._stubs import install_missing_stubs

        install_missing_stubs()
        from ats_client import AtsClient, AtsConfig

        with tempfile.TemporaryDirectory() as d:
            cfg = AtsConfig(state_file=os.path.join(d, "ats_state.json"))
            c1 = AtsClient(cfg)
            c1._last_state_code = "SOURCE_B"
            c1._state_since_ts = 1_700_000_000
            c1._enforced_total = 2
            c1._save_persisted_state()
            c1.close()

            c2 = AtsClient(cfg)
            self.assertEqual(c2._last_state_code, "SOURCE_B")
            self.assertEqual(c2._state_since_ts, 1_700_000_000)
            self.assertEqual(c2._boot_code, "SOURCE_B")
            self.assertEqual(c2._boot_since_ts, 1_700_000_000)
            self.assertEqual(c2._enforced_total, 2)
            c2.close()

    def test_no_state_file_means_in_memory(self):
        from tests._stubs import install_missing_stubs

        install_missing_stubs()
        from ats_client import AtsClient, AtsConfig

        c = AtsClient(AtsConfig())
        self.assertIsNone(c._boot_code)
        c._last_state_code = "SOURCE_A"
        c._save_persisted_state()  # no-op without state_file
        c.close()
