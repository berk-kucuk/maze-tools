"""Masking for reports that leave the machine (maze-audit --full).

A report is sent to a stranger, so the rule is: when in doubt, mask. Three
layers, all applied to every line before it is shown or written:

1. what this machine is known to hold (user names, hostname, SSIDs, serials,
   volume labels ...) is collected at the start and replaced wherever it occurs;
2. anything that LOOKS private (MAC, IP, UUID, e-mail, token, key, URL, .onion,
   paths inside a home folder) is replaced by shape;
3. leaks() reads the finished text once more and names what is still in it.

Repeated values get the same number (<mac-1>), so a reader can still tell that
two lines are about the same device.
"""
from __future__ import annotations

import ipaddress
import os
import pwd
import re
import socket
import subprocess
from pathlib import Path

# Words too common to hide: replacing them everywhere would destroy the report,
# and they identify nobody. A user called "maze" is only masked where the text
# says it is a user (/home/maze, user=maze, maze@host).
COMMON = {
    "maze", "mazelinux", "linux", "arch", "archlinux", "root", "user", "admin", "test",
    "guest", "ghost", "home", "local", "localhost", "live", "desktop", "laptop", "pc",
    "computer", "default", "system", "data", "backup", "boot", "efi", "esp", "root",
    "swap", "disk", "usb", "windows", "recovery", "basic", "main", "work", "wifi",
    "ethernet", "wired", "connection", "network", "lo", "docker0", "none", "null",
    "unknown", "audio", "video", "games", "store", "vault", "guard", "cloak", "key",
    "crypto_luks", "btrfs", "ext4", "vfat", "ntfs", "luks", "tor", "vpn", "qlam", "haze",
    "error", "warning", "failed", "service", "python", "bash", "kernel", "session",
    "not", "for", "the", "and", "to be filled by o.e.m.", "default string", "0123456789",
    "system serial number", "not specified", "o.e.m.",
}

HOSTS_OK = re.compile(
    r"^(?:[\w-]+\.)*(?:mazelinux\.com\.tr|archlinux\.org|kernel\.org|kde\.org|freedesktop\.org|"
    r"flathub\.org|localhost|github\.com|www\.w3\.org|w3\.org)$", re.I)

_HEX = "[0-9A-Fa-f]"
RE_PEM = re.compile(r"-----BEGIN [^-]+-----.*?(?:-----END [^-]+-----|\Z)", re.S)
RE_MAC = re.compile(rf"(?<![0-9A-Fa-f:-]){_HEX}{{2}}(?:([:-]){_HEX}{{2}})(?:\1{_HEX}{{2}}){{4,6}}(?![0-9A-Fa-f:-])")
RE_UUID = re.compile(rf"(?<!{_HEX}){_HEX}{{8}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{12}}(?!{_HEX})")
RE_FATID = re.compile(r"(?<=by-uuid/)[^\s/'\"]+")
RE_BYID = re.compile(r"(by-(?:id|label|partlabel)/)[^\s'\"]+")
RE_IP4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
RE_IP6 = re.compile(rf"(?<![\w:.])(?:{_HEX}{{0,4}}:){{2,7}}{_HEX}{{0,4}}(?![\w:])")
RE_MAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
RE_ONION = re.compile(r"\b[a-z2-7]{16}(?:[a-z2-7]{40})?\.onion\b", re.I)
RE_URL = re.compile(r"\b([a-z][a-z0-9+.-]{1,12})://([^\s'\"<>)\]]+)", re.I)
RE_KNOWN_TOKEN = re.compile(r"\b(?:(?:sk|pk|rk)-[-_A-Za-z0-9]{12,}|(?:gh[pousr]|github_pat|glpat|xox[abprs]|hf)[-_](?=\S*\d)[-_A-Za-z0-9]{12,}|"
                            r"AIza[-_A-Za-z0-9]{20,}|AKIA[A-Z0-9]{12,}|eyJ[-_A-Za-z0-9.]{12,})")
RE_LONGHEX = re.compile(rf"(?<![0-9A-Za-z]){_HEX}{{24,}}(?![0-9A-Za-z])")
RE_B64 = re.compile(r"(?<![A-Za-z0-9+/_=.-])[A-Za-z0-9+/_-]{32,}={0,2}(?![A-Za-z0-9+/_=])")
RE_SECRET = re.compile(
    r"(?i)\b((?:[\w-]*(?:password|passwd|passphrase|secret|token|api[_-]?key|apikey|psk|"
    r"credential|cookie|authorization|private[_-]?key|parola|sifre|şifre))\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|\S+)")
RE_SERIAL = re.compile(r"(?i)\b((?:serial(?:[ _-]?(?:number|no|short))?|wwn|s/n|asset[ _-]?tag|imei)\s*[=:]\s*)(\S+)")
RE_SSID = re.compile(r"(?i)\b(b?ssid\s*[=:]?\s*)('[^']*'|\"[^\"]*\"|[^\s,;]+)")
RE_NMCON = re.compile(r"(?i)\b(connection(?:-activate)?:? \(?)('[^']*'|\"[^\"]*\")")
RE_SUDO = re.compile(r"\b(COMMAND|PWD|TTY)=.*")
RE_HOME = re.compile(r"/(?:var/)?home/([^/\s'\":,;)]+)|/run/media/([^/\s'\":,;)]+)")
RE_USERCTX = r"(?i)((?:/home/|/run/media/|/mail/|user(?:name)?[ =:'\"]+|for user |by |acct=\"?|\bUSER=|session of |\()){0}(?=[@/\s'\")\],;:.]|$)"
_HOME_DOT = re.compile(r"((?:/\.[^/\s'\":,;)]+)(?:/[^/\s'\":,;)]+){0,3})((?:/[^\s'\":,;)]*)?)")


def _out(*cmd: str) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=8, errors="replace",
                              stdin=subprocess.DEVNULL, env={**os.environ, "LC_ALL": "C"}).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def _read(p) -> str:
    try:
        return Path(p).read_text(errors="replace").strip()
    except OSError:
        return ""


class Redactor:
    def __init__(self) -> None:
        self.known: dict[str, str] = {}      # value -> kind
        self.names: set[str] = set()         # login names, common ones included
        self._num: dict[tuple[str, str], int] = {}
        self._count: dict[str, int] = {}
        self._rx: re.Pattern | None = None
        self._ctx: list[tuple[re.Pattern, str]] = []

    # ── what this machine holds ─────────────────────────────────────────────
    def add(self, kind: str, value: str) -> None:
        v = (value or "").strip()
        if len(v) < 3 or v.lower() in COMMON or re.fullmatch(r"[0.\-_ xX]+", v):
            return
        if kind == "name" and re.fullmatch(r"\d{1,4}", v):
            return
        self.known.setdefault(v, kind)

    def collect(self) -> "Redactor":
        for u in pwd.getpwall():
            if 1000 <= u.pw_uid < 60000:
                self.names.add(u.pw_name)
                self.add("user", u.pw_name)
                if u.pw_name in ("ghost", "nobody"):
                    continue                     # Maze Ghost's own account; its "full name" is a sentence
                gecos = u.pw_gecos.split(",")[0].strip()
                self.add("name", gecos)
                for part in gecos.split():
                    if len(part) >= 4:
                        self.add("given name", part)
        host = {socket.gethostname(), _read("/etc/hostname"), _out("hostnamectl", "--pretty").strip()}
        for h in host:
            self.add("host", h)
            self.add("host", h.split(".")[0])
        for f in ("/etc/machine-id", "/proc/sys/kernel/random/boot_id"):
            self.add("id", _read(f))
        for f in ("product_serial", "board_serial", "chassis_serial", "product_uuid",
                  "chassis_asset_tag", "board_asset_tag"):
            self.add("serial", _read(f"/sys/class/dmi/id/{f}"))
        for line in _out("nmcli", "-t", "-e", "no", "-f", "NAME", "connection").splitlines():
            if not re.fullmatch(r"(Wired connection \d+|lo|docker\d*|br-.*|virbr\d*|tun\d*|vmnet\d*)", line):
                self.add("network", line)
        for line in _out("nmcli", "-t", "-e", "no", "-f", "SSID", "device", "wifi", "list",
                         "--rescan", "no").splitlines():
            self.add("network", line)
        for line in _out("lsblk", "-rno", "SERIAL").splitlines() + _out("lsblk", "-rno", "WWN").splitlines():
            self.add("serial", line)
        for col in ("LABEL", "PARTLABEL"):
            for line in _out("lsblk", "-lno", col).splitlines():
                low = line.lower()
                if not re.search(r"efi|boot|microsoft|recovery|maze_|swap|basic data|linux|iso9660|^zram\d", low):
                    self.add("volume", line)
        for line in _out("bluetoothctl", "devices").splitlines():
            parts = line.split(" ", 2)
            if len(parts) == 3:
                self.add("bluetooth", parts[2])
        for line in _read("/etc/resolv.conf").splitlines():
            if line.startswith(("search", "domain")):
                for d in line.split()[1:]:
                    if d != "." and "." in d:
                        self.add("domain", d)
        self._build()
        return self

    def _build(self) -> None:
        # Longest first, so "MyHome 5G" goes before "MyHome".
        # Parts of a person's name can be words ("Mark", "Grace"): only as written.
        def one(v: str) -> str:
            if self.known[v] == "given name":
                return rf"(?-i:(?<![A-Za-z0-9]){re.escape(v)}(?![A-Za-z0-9]))"
            return re.escape(v) if len(v) >= 6 else rf"(?<![A-Za-z0-9]){re.escape(v)}(?![A-Za-z0-9])"
        parts = [one(v) for v in sorted(self.known, key=len, reverse=True)]
        self._lower = {v.lower(): (v, k) for v, k in self.known.items()}
        self._rx = re.compile("|".join(parts), re.I) if parts else None
        self._ctx = [(re.compile(RE_USERCTX.replace("{0}", re.escape(n))), n)
                     for n in self.names if n not in self.known]

    # ── masking ─────────────────────────────────────────────────────────────
    def _tag(self, kind: str, value: str) -> str:
        key = (kind, value.lower())
        if key not in self._num:
            self._count[kind] = self._count.get(kind, 0) + 1
            self._num[key] = self._count[kind]
        return f"<{kind}-{self._num[key]}>"

    def _ip4(self, m: re.Match) -> str:
        try:
            ip = ipaddress.ip_address(m[0])
        except ValueError:
            return m[0]
        if ip.is_loopback or ip.is_unspecified or m[0].startswith("255.") or m[0].startswith("0."):
            return m[0]
        return self._tag("lan-ip" if ip.is_private else "ip", m[0])

    def _ip6(self, m: re.Match) -> str:
        try:
            ip = ipaddress.ip_address(m[0])
        except ValueError:
            return m[0]
        if ip.is_loopback or ip.is_unspecified:
            return m[0]
        return self._tag("ip6", str(ip))

    def _url(self, m: re.Match) -> str:
        if m[1].lower() in ("file", "qrc", "qml"):
            return m[0]
        host = re.split(r"[/?#]", m[2], maxsplit=1)[0]
        if "@" not in host and HOSTS_OK.match(host.rsplit(":", 1)[0]):
            return re.sub(r"\?.*", "?<query>", m[0])
        if re.match(r"^(127\.|\[::1\])", host):
            return m[0]
        return f"{m[1]}://<url>"

    @staticmethod
    def _b64(m: re.Match) -> str:
        v = m[0]
        # Paths and unit names are also "32 word characters". In a key, upper case,
        # lower case and digits alternate all the time; in readable text rarely.
        kind = ["a" if c.islower() else "A" if c.isupper() else "0" if c.isdigit() else "-" for c in v]
        turns = sum(a != b for a, b in zip(kind, kind[1:])) / len(v)
        return "<token>" if len({"a", "A", "0"} & set(kind)) == 3 and turns > 0.38 else v

    def _home(self, text: str) -> str:
        """~/… keeps the first parts of a settings path; a document's name goes."""
        out, pos = [], 0
        for m in RE_HOME.finditer(text):
            if m.start() < pos:
                continue
            out.append(text[pos:m.start()])
            pos = m.end()
            if m[2]:                                   # /run/media/<user>/<label>/…
                r = re.match(r"/[^'\"\n]*", text[pos:])
                out.append("/run/media/<user>" + ("/<volume>" if r else ""))
                pos += r.end() if r else 0
                continue
            out.append("~")
            d = _HOME_DOT.match(text, pos)
            if d:
                out.append(d[1] + ("/…" if d[2] not in ("", "/") else d[2]))
                pos = d.end()
            elif text[pos:pos + 1] == "/":
                quote = text[m.start() - 1:m.start()]
                stop = quote if quote in ("'", '"') and quote else None
                end = text.find(stop, pos) if stop else -1
                nl = text.find("\n", pos)
                nl = len(text) if nl < 0 else nl
                end = end if 0 <= end < nl else nl
                if text[pos:end].strip("/ "):
                    out.append("/<path>")
                pos = end
        out.append(text[pos:])
        return "".join(out)

    def __call__(self, text: str) -> str:
        t = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|[\x00-\x08\x0b-\x1f\x7f]", "", text)
        t = RE_PEM.sub("<key block>", t)
        t = RE_SUDO.sub(r"\1=<masked>", t)
        t = self._home(t)
        t = RE_URL.sub(self._url, t)
        t = RE_ONION.sub("<onion>", t)
        t = RE_MAIL.sub(lambda m: m[0] if re.search(r"\.(service|socket|timer|slice|scope|path|conf|mount)(\.d)?$", m[0])
                        else "<mail>", t)
        t = RE_SECRET.sub(lambda m: m[1] + "<secret>", t)
        t = RE_SERIAL.sub(lambda m: m[0] if m[2].startswith("<") else m[1] + self._tag("serial", m[2]), t)
        t = RE_SSID.sub(lambda m: m[1] + "<ssid>", t)
        t = RE_NMCON.sub(lambda m: m[1] + "<network>", t)
        t = RE_UUID.sub(lambda m: self._tag("uuid", m[0]), t)
        t = RE_FATID.sub(lambda m: m[0] if m[0].startswith("<") else self._tag("uuid", m[0]), t)
        t = RE_BYID.sub(r"\1<disk>", t)
        t = RE_MAC.sub(lambda m: self._tag("mac", m[0]), t)
        t = RE_IP4.sub(self._ip4, t)
        t = RE_IP6.sub(self._ip6, t)
        if self._rx:
            def known(m: re.Match) -> str:
                v, kind = self._lower.get(m[0].lower(), (m[0], "private"))
                return self._tag(kind.replace("given ", ""), v)
            t = self._rx.sub(known, t)
        for rx, name in self._ctx:
            t = rx.sub(lambda m, n=name: m[1] + self._tag("user", n), t)
        t = RE_KNOWN_TOKEN.sub("<token>", t)
        t = RE_LONGHEX.sub("<hex>", t)
        t = RE_B64.sub(self._b64, t)
        return t

    # ── the last look ───────────────────────────────────────────────────────
    def leaks(self, text: str) -> list[str]:
        """Kinds of private data still in the finished text (never the data)."""
        found = []
        for v, kind in self.known.items():
            if kind == "given name":
                hit = re.search(rf"(?<![A-Za-z0-9]){re.escape(v)}(?![A-Za-z0-9])", text)
            elif len(v) >= 6:
                hit = v.lower() in text.lower()
            else:
                hit = re.search(rf"(?<![A-Za-z0-9]){re.escape(v)}(?![A-Za-z0-9])", text, re.I)
            if hit:
                found.append(kind)
        for m in RE_HOME.finditer(text):
            if (m[1] or m[2]) not in ("<user>",):
                found.append("home path")
        for rx, kind in ((RE_MAC, "MAC"), (RE_UUID, "UUID"), (RE_ONION, "onion"), (RE_LONGHEX, "long hex"),
                         (RE_PEM, "key block"), (RE_KNOWN_TOKEN, "token")):
            if rx.search(text):
                found.append(kind)
        if any(self._ip4(m) != m[0] for m in RE_IP4.finditer(text)):
            found.append("IP address")
        if any(self._ip6(m) != m[0] for m in RE_IP6.finditer(text)):
            found.append("IPv6 address")
        return sorted(set(found))
