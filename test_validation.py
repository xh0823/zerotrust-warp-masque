import base64
import unittest

import zerotrust2wg
import zt_masque


class WireGuardValidationTests(unittest.TestCase):
    def test_rejects_missing_peer(self):
        with self.assertRaisesRegex(ValueError, "缺少 WireGuard peer"):
            zerotrust2wg.pick_peer({"config": {"peers": []}})

    def test_rejects_missing_endpoint(self):
        key = base64.b64encode(b"x" * 32).decode()
        with self.assertRaisesRegex(ValueError, "Endpoint"):
            zerotrust2wg.pick_peer({"config": {"peers": [{"public_key": key, "endpoint": {}}]}})

    def test_valid_peer(self):
        key = base64.b64encode(b"x" * 32).decode()
        got = zerotrust2wg.pick_peer({"config": {"peers": [{"public_key": key, "endpoint": {"host": "162.159.193.7:2408"}}]}})
        self.assertEqual(got, (key, "162.159.193.7:2408"))

    def test_rejects_missing_ipv4(self):
        with self.assertRaisesRegex(ValueError, "缺少隧道 IPv4"):
            zerotrust2wg.pick_addresses({"config": {"interface": {"addresses": {}}}})


class MasqueValidationTests(unittest.TestCase):
    def test_host_only(self):
        self.assertEqual(zt_masque.host_only("162.159.197.2:0"), "162.159.197.2")
        self.assertEqual(zt_masque.host_only("[2606:4700:102::2]:0"), "2606:4700:102::2")

    def test_rejects_missing_ipv4(self):
        with self.assertRaisesRegex(ValueError, "缺少隧道 IPv4"):
            zt_masque.pick_addresses({"config": {"interface": {"addresses": {}}}})

    def test_rejects_non_masque_device(self):
        with self.assertRaisesRegex(ValueError, "不是 masque"):
            zt_masque.build_and_save({"tunnel_type": "wireguard"}, "x", "token")


if __name__ == "__main__":
    unittest.main()
