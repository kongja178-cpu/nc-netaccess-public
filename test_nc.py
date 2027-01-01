import unittest

import nc


class ReadOnlyTest(unittest.TestCase):
    def test_allowed(self):
        for cmd, platform in [("show ip int brief", "cisco_ios"), ("get system status", "fortinet"),
                              ("display version", "huawei"), ("ping 192.0.2.1", "cisco_ios"),
                              ("execute ping 192.0.2.1", "fortinet"), ("diagnose sys session stat", "fortinet"),
                              ("/ip address print detail", "mikrotik_routeros")]:
            self.assertTrue(nc.is_read_only(cmd, platform), cmd)

    def test_refused(self):
        for cmd, platform in [("reload", "cisco_ios"), ("show version\rreload", "cisco_ios"),
                              ("show version\nreload", "cisco_ios"), ("show version\x1areload", "cisco_ios"),
                              ("show version\n", "cisco_ios"), ("show run > tftp://192.0.2.1/x", "cisco_ios"),
                              ("show run | redirect flash:x", "cisco_ios"), ("diagnose sys kill 9 100", "fortinet"),
                              ("execute ping-options source 192.0.2.1", "fortinet"),
                              ("/routing ospf instance disable 0", "mikrotik_routeros"),
                              ("/ip address print file=x", "mikrotik_routeros"),
                              ("/ppp secret print", "mikrotik_routeros"), ("", "cisco_ios")]:
            self.assertFalse(nc.is_read_only(cmd, platform), repr(cmd))


class ScrubTest(unittest.TestCase):
    def test_secrets_masked(self):
        for line in ["snmp-server community FAKE RO", "snmp-server host 192.0.2.1 version 2c FAKE",
                     "username a secret 5 FAKE", "enable secret 9 FAKE", "tacacs-server key 7 FAKE",
                     " key-string 7 FAKE", "ntp authentication-key 1 md5 FAKE", " password cipher FAKE",
                     "set password ENC FAKE", "set psksecret ENC FAKE", "set auth-pwd ENC FAKE",
                     "snmp-agent community read cipher FAKE", "snmp-server user u g v3 auth sha FAKE",
                     "wpa-psk ascii 0 FAKE", "/user add name=a password=FAKE group=read",
                     "-----BEGIN RSA PRIVATE KEY-----\nFAKE\n-----END RSA PRIVATE KEY-----"]:
            self.assertNotIn("FAKE", nc.scrub(line, []), line)

    def test_known_secret_and_normal_text(self):
        self.assertEqual(nc.scrub("banner hunter2", ["hunter2"]), "banner ********")
        text = "GigabitEthernet0/1 is up, line protocol is up\r\nHostname: fw-01-dc1\r\n"
        self.assertEqual(nc.scrub(text, []), text)


if __name__ == "__main__":
    unittest.main()
