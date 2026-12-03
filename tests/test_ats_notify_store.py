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
