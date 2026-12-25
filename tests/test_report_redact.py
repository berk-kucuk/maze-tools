#!/usr/bin/env python3
"""maze-audit --full must not leak. Run: python3 tests/test_report_redact.py

Every name, address and key below is invented."""
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "maze-tools/usr/local/lib/maze"))
from maze_report_redact import Redactor  # noqa: E402


def machine() -> Redactor:
    r = Redactor()
    r.names = {"maze", "ada", "mehmety"}
    for kind, value in (("user", "maze"), ("user", "ada"), ("user", "mehmety"), ("host", "ada-thinkpad"),
                        ("network", "Ev Wifi 5G"), ("name", "Mark Yıldız"), ("given name", "Mark"),
                        ("serial", "PF2ABC12")):
        r.add(kind, value)
    r._build()
    return r


PRIVATE = [                                 # (line, what must not survive)
    ("sudo[1]: ada : PWD=/home/ada/Gizli ; COMMAND=/usr/bin/cat /etc/x", ["ada", "Gizli", "cat"]),
    ("/home/ada/Belgeler/vergi 2025.pdf: No such file", ["ada", "Belgeler", "vergi", "2025"]),
    ("open '/home/maze/Documents/a b.txt' failed", ["Documents", "b.txt", "/home/maze"]),
    ("/run/media/ada/YEDEK DISK/foto", ["YEDEK", "DISK", "foto"]),
    ("SerialNumber: 4C530001240912117034", ["4C53"]),
    ("board PF2ABC12", ["PF2ABC12"]),
    ("wlan0: aa:bb:cc:dd:ee:ff SSID 'Ev Wifi 5G' ssid=Komsu", ["aa:bb", "Ev Wifi", "Komsu"]),
    ("inet 192.168.1.23/24 fe80::1234:5678:9abc:def0/64 85.12.4.9:443", ["192.168", "fe80", "85.12"]),
    ("connection 'Evim' (uuid 3f2504e0-4f89-11d3-9a0c-0305e82c3301)", ["Evim", "3f2504e0"]),
    ("mail ayse@example.com", ["ayse", "example.com"]),
    ("https://bank.example.com/a?token=abc http://user:pw@host/", ["bank", "abc", "pw@"]),
    ("api_key=sk-ant-api03-abcdef123456 password: hunter2", ["sk-ant", "hunter2"]),
    ("machine 0123456789abcdef0123456789abcdef", ["0123456789abcdef"]),
    ("key qL9x+Zk3Tt7aBcDeFgHiJkLmNoPqRsTuVwXyZ012345=", ["qL9x"]),
    ("Mark on ADA-THINKPAD", ["Mark", "THINKPAD"]),
    ("/dev/disk/by-id/nvme-Samsung_S64DNX0R123 /dev/disk/by-uuid/1234-ABCD", ["Samsung", "1234-ABCD"]),
    ("ghp_abcdefghij1234567890 expyuzz4wqqyqhjn.onion", ["ghp_", "expyuzz"]),
    ("-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----", ["MIIabc"]),
]
KEPT = [                                    # masking these would make a report useless
    "pcieport 0000:00:1c.0: AER; time 15:30:32; version 1.24.0-12 std::vector maze::add",
    "maze-tools maze-ghost-cleanup.service maze-gaming-scx@x.service user@1000.service",
    "plymouth-poweroff.service.d/10-maze-fontconfig-no-mmap.conf 127.0.0.1 ::1",
    "vmware-workstation/25H2u1_25219725, 6.18.70-1-lts /boot/EFI/systemd/systemd-bootx64.efi",
    "/etc/skel/.config/kwinrc https://repo.mazelinux.com.tr/packages mark the disk",
]


class Redaction(unittest.TestCase):
    def test_private_things_go(self):
        for line, gone in PRIVATE:
            with self.subTest(line=line):
                r = machine()
                out = r(line)
                for word in gone:
                    self.assertNotIn(word, out)
                self.assertEqual(r.leaks(out), [])
                self.assertEqual(r(out), out, "masking twice changes nothing")

    def test_useful_things_stay(self):
        for line in KEPT:
            self.assertEqual(machine()(line), line)

    def test_the_last_look_sees_what_is_left(self):
        for line in ("host ada-thinkpad", "aa:bb:cc:dd:ee:ff", "/home/ada/x", "192.168.1.5",
                     "3f2504e0-4f89-11d3-9a0c-0305e82c3301"):
            self.assertTrue(machine().leaks(line), line)

    def test_same_value_same_number(self):
        r = machine()
        self.assertEqual(r("aa:bb:cc:dd:ee:ff"), r("AA:BB:CC:DD:EE:FF"))
        self.assertNotEqual(r("aa:bb:cc:dd:ee:ff"), r("aa:bb:cc:dd:ee:fe"))


if __name__ == "__main__":
    unittest.main()
