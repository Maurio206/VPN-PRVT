"""Unit-Tests (nur Standardbibliothek):  python -m unittest discover -s tests -v"""

import base64
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ["PRVTVPN_SKIP_ACL"] = "1"

from prvtvpn import core, leaktest, remote, wgconfig  # noqa: E402
from prvtvpn.store import TunnelMeta, TunnelStore  # noqa: E402


def key() -> str:
    return base64.b64encode(os.urandom(32)).decode()


def good_config(**over) -> str:
    kw = dict(private_key=key(), address4="10.86.0.2/32", address6="fd12:3456:789a:1::2/128",
              dns=["10.86.0.1", "fd12:3456:789a:1::1"], server_public_key=key(),
              preshared_key=key(), endpoint_host="203.0.113.10", endpoint_port=51820)
    kw.update(over)
    return wgconfig.build_client_config(**kw)


class KeyValidation(unittest.TestCase):
    def test_valid(self):
        for _ in range(50):
            self.assertTrue(wgconfig.is_valid_key(key()))

    def test_invalid(self):
        for bad in ["", "abc", "A" * 44, key()[:-1], key() + "x", key().replace("=", "A"),
                    key()[:43] + "\n", None, "ÄÖÜ" * 15]:
            self.assertFalse(wgconfig.is_valid_key(bad), bad)

    def test_non_canonical_last_char_rejected(self):
        k = key()
        bad = k[:42] + "B="          # B hat gesetzte Füllbits -> kein gültiger 32-Byte-Schlüssel
        self.assertFalse(wgconfig.is_valid_key(bad))


class Hosts(unittest.TestCase):
    def test_hosts(self):
        for ok in ["1.2.3.4", "2001:db8::1", "vpn.example.com", "my-box.dyndns.org", "localhost"]:
            self.assertTrue(wgconfig.is_valid_host(ok), ok)
        for bad in ["", "http://x.de", "a b", "-x.de", "x..de", "x.de:22", "x;rm -rf", "ä.de", "a" * 64 + ".de"]:
            self.assertFalse(wgconfig.is_valid_host(bad), bad)

    def test_endpoint_roundtrip(self):
        self.assertEqual(wgconfig.parse_endpoint("1.2.3.4:51820"), ("1.2.3.4", 51820))
        self.assertEqual(wgconfig.parse_endpoint("[2001:db8::1]:443"), ("2001:db8::1", 443))
        self.assertEqual(wgconfig.format_endpoint("2001:db8::1", 443), "[2001:db8::1]:443")
        self.assertEqual(wgconfig.parse_endpoint("vpn.example.com:1"), ("vpn.example.com", 1))
        for bad in ["1.2.3.4", "1.2.3.4:0", "1.2.3.4:70000", "[zz]:1", "a b:1"]:
            with self.assertRaises((wgconfig.ConfigError, ValueError)):
                wgconfig.parse_endpoint(bad)


class BuildAndAudit(unittest.TestCase):
    def test_generated_config_is_full_tunnel_with_killswitch(self):
        text = good_config()
        cfg = wgconfig.parse(text)
        findings = wgconfig.audit(cfg)
        self.assertFalse([f for f in findings if f.level in ("fehler", "warnung")], findings)
        peer = cfg.peers[0]
        self.assertEqual(peer.list_values("AllowedIPs"), ["0.0.0.0/0", "::/0"])
        self.assertEqual(len(cfg.peers), 1)
        self.assertEqual(cfg.interface.list_values("DNS"), ["10.86.0.1", "fd12:3456:789a:1::1"])
        self.assertIn("PersistentKeepalive = 25", text)
        self.assertNotIn("PostUp", text)

    def test_ipv6_endpoint(self):
        text = good_config(endpoint_host="2001:db8::5")
        self.assertIn("Endpoint = [2001:db8::5]:51820", text)

    def test_injection_rejected(self):
        with self.assertRaises((wgconfig.ConfigError, ValueError)):
            good_config(endpoint_host="1.2.3.4\nPostUp = calc.exe")
        with self.assertRaises((wgconfig.ConfigError, ValueError)):
            good_config(dns=["10.86.0.1\nPostUp = calc.exe"])
        with self.assertRaises(wgconfig.ConfigError):
            good_config(server_public_key=key() + "\nPostUp = calc.exe")

    def test_dns_required(self):
        with self.assertRaises(wgconfig.ConfigError):
            good_config(dns=[])

    def test_mtu(self):
        self.assertIn("MTU = 1380", good_config(mtu=1380))
        with self.assertRaises(wgconfig.ConfigError):
            good_config(mtu=900)

    def test_audit_detects_leaks(self):
        text = (f"[Interface]\nPrivateKey = {key()}\nAddress = 10.0.0.2/32\nPostUp = evil.exe\n\n"
                f"[Peer]\nPublicKey = {key()}\nAllowedIPs = 10.0.0.0/24\nEndpoint = vpn.example.com:51820\n")
        cfg = wgconfig.parse(text)
        msgs = " | ".join(f.message for f in wgconfig.audit(cfg))
        self.assertIn("DNS", msgs)
        self.assertIn("IPv6", msgs)
        self.assertIn("IPv4", msgs)
        self.assertIn("PostUp", msgs)
        clean = wgconfig.sanitize(cfg).render()
        self.assertNotIn("PostUp", clean)

    def test_audit_table_off_is_error(self):
        text = good_config().replace("[Peer]", "Table = off\n\n[Peer]", 1)
        # Table steht nun am Ende von [Interface]
        cfg = wgconfig.parse(text)
        self.assertTrue(wgconfig.has_errors(wgconfig.audit(cfg)))

    def test_two_peers_warn_killswitch(self):
        text = good_config() + f"\n[Peer]\nPublicKey = {key()}\nAllowedIPs = 10.9.0.0/24\nEndpoint = 1.1.1.1:1\n"
        msgs = " ".join(f.message for f in wgconfig.audit(wgconfig.parse(text)))
        self.assertIn("Kill-Switch", msgs)

    def test_parse_errors(self):
        for bad in ["", "[Interface]\n", "[Peer]\nPublicKey = x\n", "[Interface]\nFoo = 1\n[Peer]\n",
                    "PrivateKey = x\n", "[Interface]\nPrivateKey\n[Peer]\n", "[Wat]\n"]:
            with self.assertRaises(wgconfig.ConfigError, msg=bad):
                wgconfig.parse(bad)

    def test_parse_case_and_comments(self):
        text = good_config().replace("PrivateKey", "privatekey") + "# Kommentar\n"
        cfg = wgconfig.parse(text)
        self.assertTrue(wgconfig.is_valid_key(cfg.interface.get("PrivateKey")))
        self.assertIn("PrivateKey = ", cfg.render())


class RemoteParsing(unittest.TestCase):
    def block(self, **over):
        d = dict(version="1.0.0", server_public_key=key(), listen_port="51820", preshared_key=key(),
                 address4="10.86.0.2/32", address6="fd12:3456:789a:1::2/128", dns4="10.86.0.1",
                 dns6="fd12:3456:789a:1::1")
        d.update(over)
        body = "\n".join(f"{k}={v}" for k, v in d.items() if v is not None)
        return f"noise\nPRVTVPN-BEGIN\n{body}\nPRVTVPN-END\nmore noise\n"

    def test_ok(self):
        r = remote.parse_result(self.block())
        self.assertEqual(r.listen_port, 51820)
        self.assertEqual(r.address4, "10.86.0.2/32")
        self.assertEqual(r.dns6, "fd12:3456:789a:1::1")

    def test_crlf(self):
        r = remote.parse_result(self.block().replace("\n", "\r\n"))
        self.assertEqual(r.dns4, "10.86.0.1")

    def test_rejects_bad(self):
        for over in [dict(server_public_key="x"), dict(preshared_key=None), dict(listen_port="0"),
                     dict(listen_port="abc"), dict(address4="8.8.8.8/32"), dict(address4="fd00::2/128"),
                     dict(dns4="evil\nPostUp=x"), dict(address6="10.0.0.1/32")]:
            with self.assertRaises(remote.RemoteError, msg=str(over)):
                remote.parse_result(self.block(**over))

    def test_missing_block(self):
        with self.assertRaises(remote.RemoteError):
            remote.parse_result("nothing here")

    def test_target_validation(self):
        remote.ServerTarget("1.2.3.4").validate()
        for t in [remote.ServerTarget("bad host"), remote.ServerTarget("1.2.3.4", ssh_user="Root;x"),
                  remote.ServerTarget("1.2.3.4", ssh_port=0), remote.ServerTarget("1.2.3.4", dns_mode="x"),
                  remote.ServerTarget("1.2.3.4", ssh_key=Path("Z:/gibt/es/nicht"))]:
            with self.assertRaises(remote.RemoteError):
                t.validate()

    def test_remote_command_quoting(self):
        cmd = remote._remote_provision_command("laptop", key(), remote.ServerTarget("1.2.3.4"))
        self.assertIn("/usr/local/sbin/prvt-vpn provision laptop --pubkey", cmd)
        self.assertIn("sudo -n", cmd)

    def test_device_names(self):
        self.assertEqual(remote.sanitize_device_name("DESKTOP-ÄB 12"), "DESKTOP--B-12")
        self.assertEqual(remote.sanitize_device_name(""), "laptop")
        self.assertEqual(len(remote.sanitize_device_name("x" * 100)), 32)

    def test_ssh_failure_messages(self):
        self.assertIn("Host-Key", remote._explain_ssh_failure("WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!", 255))
        self.assertIn("abgelehnt", remote._explain_ssh_failure("Permission denied (publickey).", 255))


class StoreTests(unittest.TestCase):
    def test_save_list_delete(self):
        with tempfile.TemporaryDirectory() as d:
            st = TunnelStore(Path(d) / "data")
            text = good_config()
            p = st.save(TunnelMeta(name="PrvtVPN", server_host="203.0.113.10"), text)
            self.assertTrue(p.is_file())
            self.assertEqual(st.list(), ["PrvtVPN"])
            self.assertEqual(st.read_conf("PrvtVPN"), text)
            self.assertEqual(st.read_meta("PrvtVPN").server_host, "203.0.113.10")
            self.assertNotIn(".part", " ".join(os.listdir(st.tunnel_dir)))
            st.delete("PrvtVPN")
            self.assertEqual(st.list(), [])

    def test_bad_names(self):
        st = TunnelStore(Path(tempfile.gettempdir()) / "x")
        for bad in ["../evil", "a/b", "", "a" * 33, "con fig"]:
            with self.assertRaises(Exception):
                st.conf_path(bad)


class ImportFlow(unittest.TestCase):
    def test_import_sanitizes(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "fritzbox.conf"
            f.write_text(good_config().replace("[Peer]", "PostUp = calc.exe\n\n[Peer]", 1), encoding="utf-8")
            pv = core.preview_import(f)
            self.assertEqual(pv.tunnel, "fritzbox")
            self.assertNotIn("PostUp", pv.conf_text)
            st = TunnelStore(Path(d) / "data")
            core.commit_import(pv, st)
            self.assertEqual(st.list(), ["fritzbox"])

    def test_import_rejects_errors(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "x.conf"
            f.write_text("[Interface]\nPrivateKey = nope\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = nope\n",
                         encoding="utf-8")
            pv = core.preview_import(f)
            with self.assertRaises(core.PrvtVpnError):
                core.commit_import(pv, TunnelStore(Path(d) / "data"))


class SetupFlowWithFakeRemote(unittest.TestCase):
    def test_setup_builds_valid_config(self):
        spk, psk = key(), key()
        orig = remote.provision

        def fake(t, device, pub, **kw):
            self.assertTrue(wgconfig.is_valid_key(pub))
            return remote.ProvisionResult(spk, 443, psk, "10.86.0.7/32", "fd00:1:2:1::7/128",
                                          "10.86.0.1", "fd00:1:2:1::1", "1.0.0")

        remote.provision = fake
        try:
            with tempfile.TemporaryDirectory() as d:
                st = TunnelStore(Path(d))
                priv = key()
                p = core.setup_server(remote.ServerTarget("vpn.example.com", vpn_port=443), store=st,
                                      log=lambda *_: None, keygen=lambda: (priv, key()))
                text = p.read_text(encoding="utf-8")
                cfg = wgconfig.parse(text)
                self.assertEqual(cfg.interface.get("PrivateKey"), priv)
                self.assertEqual(cfg.peers[0].get("Endpoint"), "vpn.example.com:443")
                self.assertEqual(cfg.peers[0].get("PresharedKey"), psk)
                meta = st.read_meta("PrvtVPN")
                self.assertEqual(meta.ssh_user, "root")
        finally:
            remote.provision = orig


class LeakSummary(unittest.TestCase):
    def test_summary(self):
        R = leaktest.CheckResult
        self.assertIn("dicht", leaktest.summary([R("a", "ok", ""), R("b", "info", "")]))
        self.assertIn("Warn", leaktest.summary([R("a", "ok", ""), R("b", "warnung", "")]))
        self.assertIn("PROBLEM", leaktest.summary([R("a", "fehler", "")]))


if __name__ == "__main__":
    unittest.main()
