#!/usr/bin/env python3
"""maze-audit --full — the most detailed test of a Maze Linux system.

Started by `maze-audit --full`; see `maze-audit --full --help`. The one report it
writes is meant to be sent to the Maze developers by somebody who has a problem,
so three rules hold everywhere in this file:

* It only looks. Nothing on the system is changed; app functions are tried in a
  temporary folder with invented data. The few checks that do change something
  for a moment live in `state_changes()` and run only with --with-changes.
* It masks. Every line goes through maze_report_redact before it is shown or
  written, and the finished text is searched for private data once more.
* One broken check never stops the rest: every group runs on its own thread, every
  command has a time limit, and an exception becomes a result line.

What is tested is read from the installed packages themselves (their file lists,
units, presets, configuration files), so a new file or setting is covered without
touching this script. maze-audit --deep, maze-doctor, maze-boot-check and
maze-selftest are run as they are; their checks are not repeated here.
"""
from __future__ import annotations

import argparse
import configparser
import glob
import json
import os
import pwd
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from maze_report_redact import Redactor  # noqa: E402

BIN = HERE.parent.parent / "bin"
VENV_PY = "/opt/maze/venv/bin/python3"
ROOT = os.geteuid() == 0
STATES = ("FAIL", "WARN", "SKIP", "INFO", "PASS")
# Applications a Maze system can have. Missing ones are SKIP: most are a choice.
KNOWN = """maze-meta maze-tools maze-hardening maze-secureboot maze-snapshots maze-plasma-config
maze-branding mazelinux-keyring maze-python maze-wallpaper-collection maze-guard maze-cloak maze-ghost
maze-vault maze-capsule maze-key maze-store maze-terminal maze-wallpaper maze-scrub maze-backup
maze-glovebox maze-gaming maze-donate maze-connect maze-ai entropy-shield qlam haze hazedrop sentinai
linux-chan-ai said360 maze-mullvad-theme maze-mullvad-browser-theme""".split()


# ── results ──────────────────────────────────────────────────────────────────
class Group:
    """One titled part of the report. Its checks add lines to it."""

    def __init__(self, title: str) -> None:
        self.title = title
        self.lines: list[tuple[str, str, list[str]]] = []
        self.seconds = 0.0
        self.closed = False

    def add(self, state: str, text: str, detail=()) -> None:
        if self.closed:
            return                       # a check that came back after its time limit
        if isinstance(detail, str):
            detail = detail.splitlines()
        self.lines.append((state, text, [d.rstrip() for d in detail if d.strip()][:25]))

    def ok(self, text, detail=()): self.add("PASS", text, detail)
    def fail(self, text, detail=()): self.add("FAIL", text, detail)
    def warn(self, text, detail=()): self.add("WARN", text, detail)
    def skip(self, text, detail=()): self.add("SKIP", text, detail)
    def info(self, text, detail=()): self.add("INFO", text, detail)

    def check(self, good, yes: str, no: str | None = None, detail=(), bad: str = "FAIL") -> bool:
        self.add("PASS" if good else bad, yes if good else (no or yes), () if good else detail)
        return bool(good)

    def count(self, state: str) -> int:
        return sum(1 for s, _t, _d in self.lines if s == state)


# ── running things ───────────────────────────────────────────────────────────
class Result:
    def __init__(self, rc: int, out: str, err: str) -> None:
        self.rc, self.out, self.err = rc, out, err

    @property
    def text(self) -> str:
        return (self.out + "\n" + self.err).strip()


RUNNING: set[subprocess.Popen] = set()


def run(*cmd: str, timeout: float = 20, env: dict | None = None, stdin: str | None = None,
        cwd: str | None = None) -> Result:
    """Run a command; rc 124 = time limit, 127 = no such command. Never raises."""
    full = {**os.environ, "LC_ALL": "C.UTF-8", "SYSTEMD_PAGER": "", "PAGER": "cat", "NO_COLOR": "1", **(env or {})}
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace",
                             stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                             env=full, cwd=cwd, start_new_session=True)
    except OSError as e:
        return Result(127, "", str(e))
    RUNNING.add(p)
    try:
        out, err = p.communicate(stdin, timeout=timeout)
        return Result(p.returncode, out, err)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            out, err = p.communicate(timeout=3)
        except (subprocess.TimeoutExpired, ValueError):
            out, err = "", ""
        return Result(124, out or "", (err or "") + f"\nstopped after {timeout:.0f} s")
    finally:
        RUNNING.discard(p)


def have(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def desktop_user() -> pwd.struct_passwd | None:
    """Whose desktop this is: the caller, or the person behind sudo/pkexec."""
    if not ROOT:
        return pwd.getpwuid(os.getuid())
    for var in ("SUDO_UID", "PKEXEC_UID"):
        try:
            uid = int(os.environ.get(var, ""))
            if uid >= 1000:
                return pwd.getpwuid(uid)
        except (ValueError, KeyError):
            pass
    for line in run("loginctl", "list-sessions", "--no-legend").out.splitlines():
        f = line.split()
        if len(f) > 1 and f[1].isdigit() and 1000 <= int(f[1]) < 60000:
            try:
                return pwd.getpwuid(int(f[1]))
            except KeyError:
                pass
    return None


USER = desktop_user()


def session_env() -> dict[str, str]:
    if not USER:
        return {}
    rt = f"/run/user/{USER.pw_uid}"
    env = {"HOME": USER.pw_dir, "USER": USER.pw_name, "LOGNAME": USER.pw_name, "XDG_RUNTIME_DIR": rt}
    if os.path.exists(f"{rt}/bus"):
        env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={rt}/bus"
    return env


def urun(*cmd: str, timeout: float = 20, env: dict | None = None, stdin: str | None = None,
         cwd: str = "/") -> Result:
    """Run as the desktop user — never as root, whoever started the audit."""
    if not USER:
        return Result(126, "", "no desktop user found")
    e = {**session_env(), **(env or {})}
    if ROOT:
        cmd = ("runuser", "-u", USER.pw_name, "--", "env",
               *(f"{k}={v}" for k, v in {"LC_ALL": "C.UTF-8", "NO_COLOR": "1", **e}.items()), *cmd)
    return run(*cmd, timeout=timeout, env=e, stdin=stdin, cwd=cwd)


def offscreen(tmp: str) -> dict[str, str]:
    """Environment for an app try-out: no window, no real settings, no real data."""
    return {"HOME": tmp, "XDG_CONFIG_HOME": f"{tmp}/config", "XDG_DATA_HOME": f"{tmp}/data",
            "XDG_CACHE_HOME": f"{tmp}/cache", "XDG_STATE_HOME": f"{tmp}/state", "TMPDIR": tmp,
            "QT_QPA_PLATFORM": "offscreen", "DISPLAY": "", "WAYLAND_DISPLAY": "", "PYTHONDONTWRITEBYTECODE": "1"}


def user_tmp(prefix: str) -> str:
    d = tempfile.mkdtemp(prefix=f"maze-full-{prefix}-", dir="/var/tmp")
    if ROOT and USER:
        os.chown(d, USER.pw_uid, USER.pw_gid, follow_symlinks=False)
    return d


# ── packages ─────────────────────────────────────────────────────────────────
class Packages:
    """What is installed and which files each Maze package put there."""

    def __init__(self) -> None:
        self.version = dict(line.split(" ", 1) for line in run("pacman", "-Q").out.splitlines() if " " in line)
        repo = set(run("pacman", "-Slq", "mazelinux").out.split())
        theirs = {"ledger-live", "ledger-udev", "mullvad-browser", "paru", "shim-signed", "gaze"}
        self.maze = sorted(p for p in self.version
                           if p in KNOWN or p.startswith("maze") or (p in repo and p not in theirs))
        self.files: dict[str, list[str]] = {}
        out = run("pacman", "-Ql", *self.maze).out if self.maze else ""
        for line in out.splitlines():
            pkg, _, path = line.partition(" ")
            self.files.setdefault(pkg, []).append(path)
        self.owner = {f: p for p, fs in self.files.items() for f in fs if not f.endswith("/")}
        self.all = list(self.owner)

    def under(self, *prefixes: str, suffix: str = "") -> list[str]:
        return sorted(f for f in self.all if f.startswith(prefixes) and f.endswith(suffix))


PK: Packages
OPT: argparse.Namespace
GROUPS: list[tuple[str, str, object, int]] = []


def group(key: str, title: str, limit: int = 90):
    def deco(fn):
        GROUPS.append((key, title, fn, limit))
        return fn
    return deco


def text_of(path: str) -> str | None:
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return None


def aside(g: Group, bad: dict[str, list[str]], ok_text: str, n: int, state: str = "FAIL") -> None:
    """One PASS for a clean sweep, or one line per kind of problem."""
    for what, where in sorted(bad.items()):
        g.add(state, f"{what} ({len(where)})", where)
    if not bad:
        g.ok(f"{ok_text} ({n})")


# ── 1. the machine ───────────────────────────────────────────────────────────
@group("machine", "Machine, session and drivers")
def g_machine(g: Group) -> None:
    dmi = [text_of(f"/sys/class/dmi/id/{f}") or "" for f in ("sys_vendor", "product_name", "bios_version", "bios_date")]
    g.info("machine: " + " · ".join(x.strip() for x in dmi if x.strip()))
    cpu = re.search(r"model name\s*: (.*)", text_of("/proc/cpuinfo") or "")
    g.info(f"CPU: {cpu[1] if cpu else '?'}, {os.cpu_count()} threads")
    mem = {m[1]: int(m[2]) for m in re.finditer(r"(\w+):\s+(\d+) kB", text_of("/proc/meminfo") or "")}
    g.info(f"memory: {mem.get('MemTotal', 0) >> 20} GiB, available {mem.get('MemAvailable', 0) >> 20} GiB, "
           f"swap {mem.get('SwapTotal', 0) >> 20} GiB")
    g.info("kernel: " + run("uname", "-srvm").out.strip())
    osr = text_of("/etc/os-release") or ""
    g.check(re.search(r'^ID="?mazelinux', osr, re.M) or "Maze" in osr, "os-release names Maze Linux",
            "os-release does not name Maze Linux", osr, "WARN")
    virt = run("systemd-detect-virt").out.strip()
    g.info(f"virtual machine: {virt or 'none'}")
    up = float((text_of("/proc/uptime") or "0").split()[0])
    g.info(f"up for {up / 3600:.1f} h; load {' '.join((text_of('/proc/loadavg') or '').split()[:3])}")

    s = {}
    if USER:
        ids = [line.split()[0] for line in run("loginctl", "list-sessions", "--no-legend").out.splitlines()
               if len(line.split()) > 1 and line.split()[1] == str(USER.pw_uid)]
        for sid in ids:
            v = dict(x.split("=", 1) for x in run("loginctl", "show-session", sid).out.splitlines() if "=" in x)
            if v.get("Type") in ("wayland", "x11"):
                s = v
                break
    if s:
        g.check(s.get("Type") == "wayland", "desktop session runs on Wayland", f"desktop session type is {s.get('Type')}",
                bad="WARN")
        g.info(f"session: {s.get('Desktop')} state {s.get('State')}")
    else:
        g.skip("no graphical session of the user is running")
    for prog in ("kwin_wayland", "plasmashell", "pipewire", "wireplumber", "xdg-desktop-portal"):
        rc = run("pgrep", "-u", str(USER.pw_uid if USER else 0), "-x", prog[:15]).rc
        if s:
            g.check(rc == 0, f"{prog} is running", f"{prog} is not running", bad="WARN")

    block, gpus, nodrv = None, [], []
    for line in run("lspci", "-k").out.splitlines():
        if line and not line[0].isspace():
            if block and block["class"] in ("VGA", "3D", "Network", "Ethernet", "Audio") and not block["drv"]:
                nodrv.append(block["name"])
            cls = re.search(r"(VGA|3D|Network|Ethernet|Audio)", line.split(": ")[0])
            block = {"class": cls[1] if cls else "", "name": line.partition(" ")[2], "drv": ""}
            if block["class"] in ("VGA", "3D"):
                gpus.append(block)
        elif block and "Kernel driver in use" in line:
            block["drv"] = line.split(":")[1].strip()
    for x in gpus:
        g.add("PASS" if x["drv"] else "FAIL", f"graphics card: {x['name']} — driver {x['drv'] or 'NONE'}")
    if gpus or nodrv:
        g.check(not nodrv, "every graphics, network and sound device has a driver",
                "devices without a driver", nodrv, "WARN")
    if have("eglinfo"):
        r = urun("eglinfo", "-B", timeout=20)
        ren = sorted(set(re.findall(r"renderer(?: string)?: (.*)", r.out)))
        if ren:
            soft = all("llvmpipe" in x or "softpipe" in x for x in ren)
            g.add("WARN" if soft and virt in ("", "none") else "PASS",
                  "OpenGL renderer: " + " / ".join(ren) + (" (software rendering)" if soft else ""))
        else:
            g.warn("no OpenGL renderer found", r.text[-600:])
    if have("vulkaninfo"):
        r = urun("vulkaninfo", "--summary", timeout=20)
        dev = re.findall(r"deviceName\s*= (.*)", r.out)
        g.check(dev, "Vulkan devices: " + ", ".join(dev), "no Vulkan device", r.text[-400:], "WARN")
    if s and have("wpctl"):
        r = urun("wpctl", "status")
        sinks = re.search(r"Sinks:(.*?)Sources:", r.out, re.S)
        n = len(re.findall(r"\[vol:", sinks[1])) if sinks else 0
        g.check(n, f"sound outputs: {n}", "no sound output found", bad="WARN")
    for bat in glob.glob("/sys/class/power_supply/BAT*"):
        full, design = ((text_of(f"{bat}/{a}") or text_of(f"{bat}/{b}") or "0").strip()
                        for a, b in (("energy_full", "charge_full"), ("energy_full_design", "charge_full_design")))
        if full.isdigit() and design.isdigit() and int(design):
            pct = int(full) * 100 // int(design)
            g.add("INFO" if pct >= 60 else "WARN", f"battery holds {pct}% of its original capacity")
    hot = []
    for z in glob.glob("/sys/class/hwmon/hwmon*/temp*_input"):
        try:
            t = int(text_of(z) or 0) / 1000
        except ValueError:
            continue
        if t >= 95:
            hot.append(f"{(text_of(os.path.dirname(z) + '/name') or '?').strip()}: {t:.0f} °C")
    g.check(not hot, "no sensor is at 95 °C or more", "very hot", hot, "WARN")
    g.check("yes" in run("timedatectl", "show", "-p", "NTPSynchronized").out, "clock is synchronised",
            "clock is not synchronised (wrong time breaks TOTP codes, HTTPS and signatures)", bad="WARN")


# ── 2. network ───────────────────────────────────────────────────────────────
@group("network", "Network and Maze repository")
def g_network(g: Group) -> None:
    if have("nmcli"):
        st = run("nmcli", "-t", "-f", "STATE,CONNECTIVITY", "general").out.strip()
        g.check(st.startswith("connected"), f"NetworkManager: {st}", f"NetworkManager: {st or 'no answer'}", bad="WARN")
        for line in run("nmcli", "-t", "-f", "TYPE,STATE", "device").out.splitlines():
            if re.match(r"(wifi|ethernet|wireguard|tun|bt):", line):
                g.info("device " + line)
    res = run("resolvectl", "status").out
    if res:
        prot = re.search(r"Protocols: (.*)", res)
        g.info("resolved: " + (prot[1] if prot else "?"))
    rf = [f"{t}: {'blocked' if '1' in (text_of(d + '/soft') or '') + (text_of(d + '/hard') or '') else 'on'}"
          for d in glob.glob("/sys/class/rfkill/rfkill*") for t in [(text_of(d + "/type") or "?").strip()]]
    if rf:
        g.info("radios: " + ", ".join(sorted(set(rf))))
    if OPT.offline:
        g.skip("internet checks: --offline")
        return
    r = run("getent", "ahosts", "repo.mazelinux.com.tr", timeout=10)
    if not g.check(r.rc == 0, "DNS finds repo.mazelinux.com.tr", "DNS does not find repo.mazelinux.com.tr", r.err, "WARN"):
        return
    conf = text_of("/etc/pacman.conf") or ""
    sec = re.search(r"^\[mazelinux\]\s*$(.*?)(?=^\[|\Z)", conf, re.M | re.S)
    server = re.search(r"^\s*Server\s*=\s*(\S+)", sec[1], re.M) if sec else None
    if not server:
        g.fail("pacman.conf has no [mazelinux] repository with a Server line")
        return
    g.check("repo.mazelinux.com.tr" in server[1], "pacman uses repo.mazelinux.com.tr",
            f"pacman uses another address for [mazelinux]: {server[1]}", bad="WARN")
    # The database only: it is always there. A missing package URL would be cached
    # as "not found" by the CDN for hours.
    url = server[1].replace("$repo", "mazelinux").replace("$arch", "x86_64") + "/mazelinux.db"
    r = run("curl", "-fsS", "--max-time", "15", "-o", "/dev/null", "-w", "%{http_code} %{size_download} %{time_total}", url,
            timeout=20)
    g.check(r.rc == 0, f"Maze repository answers ({r.out.split()[0] if r.out else ''})", "Maze repository does not answer",
            r.err, "WARN")
    db = Path("/var/lib/pacman/sync/mazelinux.db")
    if db.exists():
        days = (time.time() - db.stat().st_mtime) / 86400
        g.add("INFO" if days < 30 else "WARN", f"package lists last refreshed {days:.0f} days ago")
        up = [x for x in run("pacman", "-Qu").out.splitlines() if x.split()[0] in PK.version]
        maze = [x for x in up if x.split()[0] in PK.maze]
        g.info(f"updates waiting in the local package lists: {len(up)}, of them Maze: {len(maze)}", maze)


# ── 3. packages ──────────────────────────────────────────────────────────────
@group("packages", "Maze packages")
def g_packages(g: Group) -> None:
    for p in PK.maze:
        g.ok(f"{p} {PK.version[p]}")
    for p in KNOWN:
        if p not in PK.version:
            g.skip(f"{p} is not installed")
    out = run("pacman", "-Qk", *PK.maze, timeout=60)
    miss, denied = [], 0
    for line in out.text.splitlines():
        if re.search(r"warning: .*\(Permission denied\)", line):
            denied += 1
        elif line.startswith("warning:") and "No such file" in line:
            miss.append(line[9:])
    g.check(not miss, "no file of a Maze package is missing", "files of Maze packages are missing", miss)
    if denied:
        g.skip(f"{denied} files can only be looked at by root")
    foreign = [p for p in PK.maze if p not in set(run("pacman", "-Slq", "mazelinux").out.split())]
    if foreign:
        g.info("installed from a file, not in the repository list: " + ", ".join(foreign))
    # The installer removes plasma-welcome on purpose (-Rdd), so plasma-meta lacks it.
    broken = [x for x in run("pacman", "-Dk", timeout=30).text.splitlines()
              if x.startswith("error") and "'plasma-welcome' dependency for 'plasma-meta'" not in x]
    g.check(not broken, "every installed package has its dependencies", "missing dependencies", broken)
    lck = Path("/var/lib/pacman/db.lck")
    g.check(not lck.exists() or run("pgrep", "-x", "pacman").rc == 0, "no stale pacman lock",
            "/var/lib/pacman/db.lck is left over; pacman refuses to run", bad="WARN")
    pn = [f for pat in ("/etc/*.pac*", "/etc/*/*.pac*", "/etc/*/*/*.pac*") for f in glob.glob(pat)
          if f.endswith((".pacnew", ".pacsave"))]
    g.check(not pn, "no unmerged .pacnew files", "configuration files waiting to be merged", pn, "WARN")


# ── 4. every shipped file ────────────────────────────────────────────────────
@group("files", "Shipped files: scripts, libraries, launchers, formats", 180)
def g_files(g: Group) -> None:
    kinds: dict[str, list[str]] = {k: [] for k in ("elf", "bash", "python")}
    links, shebangs, owner, writable, junk, suid, unread = [], [], [], [], [], [], 0
    formats: dict[str, list[str]] = {}
    nformat = {"JSON": 0, "TOML": 0, "XML/SVG": 0}
    for f in PK.all:
        try:
            st = os.lstat(f)
        except PermissionError:
            unread += 1
            continue
        except OSError:
            continue                                 # missing: reported under packages
        if re.search(r"/(\.ruff_cache|\.mypy_cache|\.pytest_cache|\.git|node_modules)/|\.(orig|rej|swp)$|~$", f):
            junk.append(f"{PK.owner[f]}: {f}")
        if stat.S_ISLNK(st.st_mode):
            if not os.path.exists(f):
                try:
                    os.stat(f)
                except PermissionError:
                    continue
                except OSError:
                    links.append(f"{f} -> {os.readlink(f)}")
            continue
        if st.st_uid != 0 and f.startswith(("/usr", "/opt", "/etc")):
            owner.append(f)
        if st.st_mode & 0o002:
            writable.append(f)
        if st.st_mode & 0o6000:
            suid.append(f"{f} mode {stat.S_IMODE(st.st_mode):o}")
        if not stat.S_ISREG(st.st_mode):
            continue
        try:
            with open(f, "rb") as fh:
                head = fh.read(200)
        except OSError:
            unread += 1
            continue
        if head.startswith(b"\x7fELF"):
            kinds["elf"].append(f)
        elif head.startswith(b"#!"):
            words = head.split(b"\n", 1)[0][2:].decode(errors="replace").split()
            interp = words[0] if words else ""
            prog = next((w for w in words[1:] if not w.startswith("-") and "=" not in w), "") if interp.endswith("/env") else interp
            if not prog or not (os.path.exists(prog) if prog.startswith("/") else have(prog)):
                shebangs.append(f"{f}: {' '.join(words)}")
            name = os.path.basename(prog)
            if name in ("bash", "sh"):
                kinds["bash"].append(f)
            elif name.startswith("python"):
                kinds["python"].append(f)
        if f.endswith(".py") and f not in kinds["python"]:
            kinds["python"].append(f)
        elif f.endswith((".sh", ".bash")) and f not in kinds["bash"]:
            kinds["bash"].append(f)
        kind = next((k for k, ext in (("JSON", ".json"), ("TOML", ".toml"),
                                      ("XML/SVG", (".xml", ".svg", ".policy"))) if f.endswith(ext)), "")
        if kind and st.st_size < 8 << 20:
            nformat[kind] += 1
            try:
                data = Path(f).read_bytes()
                if kind == "JSON":
                    json.loads(data.decode("utf-8-sig"))
                elif kind == "TOML":
                    tomllib.loads(data.decode())
                else:
                    ET.fromstring(data)
            except Exception as e:  # noqa: BLE001 — whatever the parser says is the finding
                formats.setdefault(f"{kind} file is not valid", []).append(f"{f}: {e}")

    g.check(not links, "no dead symbolic link", "symbolic links that lead nowhere", links, "WARN")
    g.check(not shebangs, "every script's interpreter is installed", "scripts whose interpreter is missing", shebangs)
    g.check(not owner, "every shipped file belongs to root", "files that do not belong to root", owner, "WARN")
    g.check(not writable, "no shipped file is writable by everyone", "files everyone can write to", writable)
    g.check(not junk, "no build leftovers in the packages", f"build leftovers were shipped ({len(junk)} files; harmless)",
            sorted({x.split(": ")[0] + ": " + x.split(": ")[1].split("_cache/")[0] + "…" for x in junk}), "WARN")
    for s in suid:
        g.info("runs with raised rights: " + s)
    if unread:
        g.skip(f"{unread} files can only be read by root")
    aside(g, formats, "JSON, TOML and XML files are valid", sum(nformat.values()))

    bad = []
    with ThreadPoolExecutor(6) as ex:
        for f, r in zip(kinds["bash"], ex.map(lambda x: run("bash", "-n", x), kinds["bash"])):
            if r.rc:
                bad.append(f"{f}: {r.err.strip()[:200]}")
        g.check(not bad, f"shell scripts parse ({len(kinds['bash'])})", "shell scripts with a syntax error", bad)
        bad = []
        for f in kinds["python"]:
            try:
                compile(Path(f).read_bytes(), f, "exec", dont_inherit=True)
            except (SyntaxError, ValueError) as e:
                bad.append(f"{f}: {e}")
            except OSError:
                pass
        g.check(not bad, f"Python files parse with Python {sys.version_info[0]}.{sys.version_info[1]} ({len(kinds['python'])})",
                "Python files with a syntax error", bad)
        bad = []
        for f, r in zip(kinds["elf"], ex.map(lambda x: run("ldd", x), kinds["elf"])):
            lost = re.findall(r"(\S+) => not found|version `([^']+)' not found", r.text)
            if lost:
                bad.append(f"{f}: {', '.join(sorted({a or b for a, b in lost}))}")
        g.check(not bad, f"programs find all their libraries ({len(kinds['elf'])})", "programs with missing libraries", bad)


def icon_names() -> set[str]:
    names = set()
    for base in ("/usr/share/icons", "/usr/share/pixmaps", "/usr/local/share/icons"):
        for _d, _s, files in os.walk(base):
            names.update(os.path.splitext(f)[0] for f in files if f.endswith((".png", ".svg", ".xpm", ".svgz")))
    return names


@group("launchers", "Menu entries and autostart")
def g_launchers(g: Group) -> None:
    # Not every .desktop file is a menu entry: SDDM themes and Dolphin's service
    # menus use the ending for formats of their own.
    files = [f for f in PK.all if f.endswith(".desktop") and re.search(r"/(applications|autostart)/", f)
             and "Hidden=true" not in (text_of(f) or "")]
    icons = icon_names()
    for f in files:
        cp = configparser.RawConfigParser(strict=False, interpolation=None)
        cp.optionxform = str
        try:
            cp.read_string(Path(f).read_text())
            d = cp["Desktop Entry"]
        except (OSError, configparser.Error, KeyError, UnicodeDecodeError) as e:
            g.fail(f"{f}: not a valid .desktop file: {e}")
            continue
        problems = []
        if d.get("Type", "Application") == "Application":
            try:
                words = [w for w in shlex.split(d.get("Exec", "")) if not w.startswith("%")]
            except ValueError:
                words = []
            if words and words[0].endswith("env"):
                words = [w for w in words[1:] if "=" not in w and not w.startswith("-")]
            if not words and d.get("DBusActivatable") != "true":
                problems.append("no Exec line")
            elif words and not (os.access(words[0], os.X_OK) if words[0].startswith("/") else have(words[0])):
                problems.append(f"program not found: {words[0]}")
        icon = d.get("Icon", "")
        if icon and not (os.path.exists(icon) if icon.startswith("/") else
                         {icon, os.path.splitext(icon)[0]} & icons):
            problems.append(f"icon not found: {icon}")
        g.check(not problems, f"{f}", f"{f}: {'; '.join(problems)}",
                bad="FAIL" if any("program" in p or "Exec" in p for p in problems) else "WARN")
    if have("desktop-file-validate"):
        bad = []
        for f in files:
            r = run("desktop-file-validate", "--no-hints", f)
            bad += [x for x in r.text.splitlines() if "error:" in x]
        g.check(not bad, "desktop-file-validate finds no error", "desktop-file-validate errors", bad, "WARN")


# ── 5. services ──────────────────────────────────────────────────────────────
def unit_state(unit: str, user: bool = False) -> dict[str, str]:
    fn = urun if user else run
    cmd = ["systemctl", *(["--user"] if user else []), "show", "-p",
           "LoadState,ActiveState,SubState,UnitFileState,Result,NRestarts,NeedDaemonReload,ConditionResult,Type,Restart,DropInPaths",
           "--", unit]
    return dict(x.split("=", 1) for x in fn(*cmd).out.splitlines() if "=" in x)


def presets(kind: str) -> list[tuple[str, str]]:
    out = []
    for f in PK.under(f"/usr/lib/systemd/{kind}-preset/", suffix=".preset"):
        for line in (text_of(f) or "").splitlines():
            w = line.split()
            if len(w) >= 2 and w[0] in ("enable", "disable"):
                out.append((w[0], w[1]))
    return out


@group("services", "Services, timers and presets")
def g_services(g: Group) -> None:
    for scope, base in (("system", "/usr/lib/systemd/system/"), ("user", "/usr/lib/systemd/user/")):
        user = scope == "user"
        if user and "DBUS_SESSION_BUS_ADDRESS" not in session_env():
            g.skip("user services: the desktop user is not logged in")
            continue
        units = [f for f in PK.under(base) if f.count("/") == 5 and re.search(r"\.(service|socket|timer|path|target)$", f)]
        for f in units:
            name = os.path.basename(f)
            if "@." in name:
                names = [x.split()[0] for x in (urun if user else run)(
                    "systemctl", *(["--user"] if user else []), "list-units", "--all", "--plain", "--no-legend",
                    name.replace("@.", "@*.")).out.splitlines() if x.split()]
                if not names:
                    g.info(f"{scope}: {name} is a template; no instance is loaded")
                    continue
            else:
                names = [name]
            for n in names:
                s = unit_state(n, user)
                what = f"{scope}: {n} — {s.get('ActiveState')}/{s.get('SubState')}, {s.get('UnitFileState') or 'instance'}"
                if s.get("LoadState") not in ("loaded",):
                    g.add("WARN" if s.get("LoadState") == "masked" else "FAIL", f"{scope}: {n} is {s.get('LoadState', 'unreadable')}")
                    continue
                if s.get("ActiveState") == "failed":
                    log = (urun if user else run)("journalctl", *(["--user"] if user else []), "-b", "-u", n, "-n", "12",
                                                  "-o", "cat", "--no-pager").out
                    g.fail(what + f", result {s.get('Result')}", log)
                    continue
                notes = []
                if s.get("NRestarts", "0") not in ("0", ""):
                    notes.append(f"restarted {s['NRestarts']} times")
                if s.get("NeedDaemonReload") == "yes":
                    notes.append("changed on disk, needs `systemctl daemon-reload`")
                if s.get("UnitFileState") == "enabled" and s.get("ActiveState") == "inactive" and s.get("ConditionResult") == "yes" \
                        and s.get("Restart", "no") != "no" and n.endswith(".service"):
                    notes.append("enabled but not running")
                g.add("WARN" if notes else "PASS", what + ("; " + "; ".join(notes) if notes else ""))
        real = [f for f in units if "@." not in os.path.basename(f)]
        r = (urun if user else run)("systemd-analyze", *(["--user"] if user else []), "verify", "--man=no",
                                    "--recursive-errors=no", *real, timeout=60)
        bad = [x for x in r.text.splitlines() if any(os.path.basename(f) in x for f in real)]
        g.check(not bad, f"{scope} units pass systemd-analyze verify ({len(real)})", f"{scope} units: systemd-analyze complains",
                bad, "WARN")

    for kind in ("system", "user"):
        for verb, unit in presets(kind):
            if "*" in unit:
                continue
            r = (urun if kind == "user" else run)("systemctl", *(["--user"] if kind == "user" else []), "is-enabled", unit)
            st = r.out.strip() or "not found"
            if verb == "enable":
                good = st in ("enabled", "static", "alias", "indirect", "generated", "enabled-runtime")
                g.check(good, f"preset: {unit} is on ({st})", f"preset wants {unit} on; it is {st}", bad="WARN")
            else:
                g.check(st not in ("enabled", "enabled-runtime"), f"preset: {unit} is off ({st})",
                        f"preset wants {unit} off; it is {st}", bad="WARN")
    failed = [x.split()[0] for x in run("systemctl", "--failed", "--plain", "--no-legend").out.splitlines() if x.split()]
    g.check(not failed, "no failed system service", "failed system services", failed, "WARN")
    failed = [x.split()[0] for x in urun("systemctl", "--user", "--failed", "--plain", "--no-legend").out.splitlines() if x.split()]
    g.check(not failed, "no failed user service", "failed user services", failed, "WARN")


@group("integration", "System integration: D-Bus, polkit, udev, pacman hooks, AppArmor, sudo")
def g_integration(g: Group) -> None:
    act = run("busctl", "list", "--activatable", "--no-legend").out
    for f in PK.under("/usr/share/dbus-1/system-services/", "/usr/share/dbus-1/services/", suffix=".service"):
        t = text_of(f) or ""
        name = (re.search(r"^Name=(.*)$", t, re.M) or ["", "?"])[1]
        exe = (re.search(r"^Exec=(\S+)", t, re.M) or ["", ""])[1]
        g.check(not exe or exe == "/bin/false" or os.access(exe, os.X_OK), f"D-Bus service {name}: program present",
                f"D-Bus service {name}: {exe} is missing")
        if "/system-services/" in f:
            g.check(re.search(rf"^{re.escape(name)}\s", act, re.M), f"D-Bus knows {name}", f"D-Bus does not offer {name}")
    for f in PK.under("/usr/share/polkit-1/actions/", suffix=".policy"):
        for a in re.findall(r'<action id="([^"]+)"', text_of(f) or ""):
            g.check(run("pkaction", "--action-id", a).rc == 0, f"polkit knows {a}", f"polkit does not know {a}")
    for f in PK.under("/usr/share/polkit-1/rules.d/", "/etc/polkit-1/rules.d/", suffix=".rules"):
        if text_of(f) is None:
            g.skip(f"{f}: only root can read it")
        elif have("node"):
            g.check(run("node", "--check", "--input-type=commonjs", "-", stdin=text_of(f)).rc == 0, f"{f} parses", f"{f}: syntax error")
        else:
            t = re.sub(r"//.*|/\*.*?\*/|\"[^\"\n]*\"|'[^'\n]*'", "", text_of(f) or "")
            g.check(all(t.count(a) == t.count(b) for a, b in ("()", "{}", "[]")), f"{f}: brackets match",
                    f"{f}: unbalanced brackets", bad="WARN")
    rules = PK.under("/usr/lib/udev/rules.d/", "/etc/udev/rules.d/", suffix=".rules")
    for f in rules:
        r = run("udevadm", "verify", "--no-style", f)
        g.check(r.rc == 0, f"udev accepts {f}", f"udev rejects {f}", r.text)
    for f in PK.under("/usr/share/libalpm/hooks/", suffix=".hook"):
        t = text_of(f) or ""
        exe = (re.search(r"^\s*Exec\s*=\s*(\S+)", t, re.M) or ["", ""])[1]
        good = os.access(exe, os.X_OK) and "[Trigger]" in t and "[Action]" in t
        g.check(good, f"pacman hook {os.path.basename(f)}: runs {exe}", f"pacman hook {os.path.basename(f)}: {exe or 'no Exec'} cannot run")
    masked = [f for f in glob.glob("/etc/pacman.d/hooks/*maze*") if os.path.realpath(f) == "/dev/null"]
    g.check(not masked, "no Maze pacman hook is switched off", "Maze pacman hooks are switched off", masked, "WARN")
    on = (text_of("/sys/module/apparmor/parameters/enabled") or "").strip() == "Y"
    g.check(on, "AppArmor is on in the kernel", "AppArmor is off in the kernel")
    loaded = text_of("/sys/kernel/security/apparmor/profiles")
    for f in PK.under("/etc/apparmor.d/"):
        if f.count("/") != 3 or not have("apparmor_parser"):
            continue
        r = run("apparmor_parser", "-Q", "-K", f, timeout=30)
        g.check(r.rc == 0, f"AppArmor profile {f} is valid", f"AppArmor profile {f} is not valid", r.text)
        if loaded is None:
            g.skip(f"whether {os.path.basename(f)} is loaded: needs root")
            continue
        for name in re.findall(r"^\s*profile\s+(\S+)", text_of(f) or "", re.M)[:1]:
            m = re.search(rf"^{re.escape(name)} \((\w+)\)", loaded, re.M)
            g.check(m, f"AppArmor profile {name} is loaded ({m[1] if m else ''})", f"AppArmor profile {name} is not loaded", bad="WARN")
    sudoers = PK.under("/etc/sudoers.d/")
    if sudoers and not ROOT:
        g.skip("sudo rules: need root")
    for f in sudoers if ROOT else ():
        r = run("visudo", "-cf", f)
        g.check(r.rc == 0, f"sudo accepts {f}", f"sudo rejects {f}", r.text)
        m = stat.S_IMODE(os.stat(f).st_mode)
        g.check(m & 0o027 == 0, f"{f} has mode {m:o}", f"{f} has mode {m:o}; expected 0440", bad="WARN")
    if ROOT and have("firewall-cmd"):
        r = run("firewall-cmd", "--check-config")
        g.check(r.rc == 0, "firewalld accepts its configuration", "firewalld rejects its configuration", r.text)
        known = run("firewall-cmd", "--get-services").out.split()
        for f in PK.under("/usr/lib/firewalld/services/", suffix=".xml"):
            n = os.path.basename(f)[:-4]
            g.check(n in known, f"firewalld knows the service {n}", f"firewalld does not know the service {n}", bad="WARN")
    elif PK.under("/usr/lib/firewalld/services/"):
        g.skip("firewalld configuration: needs root")


# ── 6. every setting ─────────────────────────────────────────────────────────
def ini_items(text: str) -> list[tuple[str, str, str]]:
    sec, out = "", []
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1]
        elif "=" in line:
            k, _, v = line.partition("=")
            out.append((sec, k.strip(), v.strip()))
    return out


def same(a: str, b: str) -> bool:
    yes, no = {"yes", "true", "1", "on"}, {"no", "false", "0", "off"}
    a, b = " ".join(a.split()).strip("\"'").lower(), " ".join(b.split()).strip("\"'").lower()
    return a == b or (a in yes and b in yes) or (a in no and b in no)


@group("kernel-settings", "Settings: kernel, one by one")
def g_kernel(g: Group) -> None:
    dirs = ("/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d")
    # systemd-sysctl: files sorted by NAME across all directories; an earlier
    # directory hides a file of the same name; the last assignment wins.
    order: dict[str, str] = {}
    for d in reversed(dirs):
        for f in glob.glob(d + "/*.conf"):
            order[os.path.basename(f)] = f
    last: dict[str, tuple[str, str]] = {}
    for name in sorted(order):
        for line in (text_of(order[name]) or "").splitlines():
            m = re.match(r"\s*-?([\w./*-]+)\s*=\s*(.*?)\s*$", line)
            if m:
                last[m[1].replace("/", ".")] = (m[2], order[name])
    ours = [(k, v, f) for f in PK.under("/etc/sysctl.d/", "/usr/lib/sysctl.d/", suffix=".conf")
            for _s, k, v in ini_items(text_of(f) or "")]
    if not ours:
        g.skip("maze-hardening is not installed")
    for k, want, f in ours:
        path = "/proc/sys/" + k.replace(".", "/")
        try:
            got = " ".join(Path(path).read_text().split())
        except PermissionError:
            g.skip(f"sysctl {k}: only root can read it")
            continue
        except OSError:
            g.add("INFO", f"sysctl {k}: this kernel does not have it")
            continue
        if got == " ".join(want.split()):
            g.ok(f"sysctl {k} = {got}")
        else:
            by = last.get(k, ("", ""))[1]
            why = f"set again by {by}" if by and by != f else "changed after boot by a program or by hand"
            g.warn(f"sysctl {k} = {got}, Maze sets {want}: {why}")
    mods = {line.split()[0] for line in (text_of("/proc/modules") or "").splitlines()}
    for f in PK.under("/usr/lib/modprobe.d/", "/etc/modprobe.d/", suffix=".conf"):
        for line in (text_of(f) or "").splitlines():
            w = line.split()
            if len(w) < 2 or w[0].startswith("#"):
                continue
            m = w[1].replace("-", "_")
            if w[0] == "blacklist" or (w[0] == "install" and "false" in line):
                g.check(m not in mods, f"module {m} is kept out", f"module {m} is loaded although {f} blocks it", bad="WARN")
            elif w[0] == "options":
                for opt in w[2:]:
                    k, _, v = opt.partition("=")
                    cur = text_of(f"/sys/module/{m}/parameters/{k}")
                    if cur is None:
                        g.info(f"module option {m}.{k}: module not loaded or value not readable")
                    else:
                        g.check(same(cur, v), f"module option {m}.{k} = {cur.strip()}",
                                f"module option {m}.{k} = {cur.strip()}, expected {v}", bad="WARN")
    if not PK.under("/usr/lib/modprobe.d/", "/etc/modprobe.d/"):
        g.info("no Maze package ships module options")


@group("audit-rules", "Settings: audit rules, one by one")
def g_auditrules(g: Group) -> None:
    files = PK.under("/etc/audit/rules.d/", suffix=".rules")
    if not files:
        g.skip("maze-hardening is not installed")
        return
    g.check(run("systemctl", "is-active", "auditd").rc == 0, "auditd is running", "auditd is not running", bad="WARN")
    if not ROOT:
        g.skip("whether the audit rules are loaded: needs root")
        return
    now = run("auditctl", "-l")
    lines = [set(x.split()) | {x} for x in now.out.splitlines()]
    if "No rules" in now.out or not lines:
        g.fail("no audit rule is loaded in the kernel (the rules file is there, but nothing is watched)",
               run("systemctl", "status", "audit-rules.service", "--no-pager", "-n", "15").out)
        return

    def fields(rule: str) -> set[str]:
        """The parts of a rule that survive auditctl's rewriting."""
        w, out = rule.split(), set()
        for i, x in enumerate(w[:-1]):
            if x == "-S":
                out |= {"S:" + s for s in w[i + 1].split(",")}
            elif x == "-F" and not w[i + 1].startswith("auid"):
                out.add(re.sub(r"^key=", "k:", w[i + 1]))
            elif x == "-k":
                out.add("k:" + w[i + 1])
            elif x == "-w":
                out.add("path=" + w[i + 1])
            elif x == "-p":
                out.add("perm=" + w[i + 1])
        return out

    have_rules = [fields(x) for x in now.out.splitlines()]
    n = 0
    for f in files:
        for line in (text_of(f) or "").splitlines():
            line = line.strip()
            if not line.startswith(("-a", "-w")):
                continue
            n += 1
            want = fields(line)
            perm = {x for x in want if x.startswith("perm=")}
            rest = want - perm

            def match(h: set[str]) -> bool:
                hp = "".join(sorted("".join(x[5:] for x in h if x.startswith("perm="))))
                hdir = {x.replace("dir=", "path=") for x in h}
                return rest <= h | hdir and hp == "".join(sorted("".join(x[5:] for x in perm)))
            label = " ".join(sorted(x for x in rest if not x.startswith("k:"))) + "  [" + \
                    ",".join(x[2:] for x in rest if x.startswith("k:")) + "]"
            g.check(any(match(h) for h in have_rules), f"audit rule loaded: {label}", f"audit rule NOT loaded: {label}")
    st = run("auditctl", "-s").out
    lost = re.search(r"^lost (\d+)", st, re.M)
    g.info(f"{len(have_rules)} rules in the kernel, {n} in the Maze file; lost events: {lost[1] if lost else '?'}")


@group("service-settings", "Settings: ssh, systemd, NetworkManager, login screen, one by one")
def g_svcsettings(g: Group) -> None:
    files = PK.under("/etc/ssh/sshd_config.d/", suffix=".conf")
    if files:
        r = run("sshd", "-T") if ROOT else run("sshd", "-G")
        if r.rc or not r.out:
            r = run("sshd", "-G")
        eff: dict[str, list[str]] = {}
        for line in r.out.splitlines():
            k, _, v = line.partition(" ")
            eff.setdefault(k.lower(), []).append(v)
        if not eff:
            g.warn("sshd does not accept its configuration", r.err)
        for f in files if eff else ():
            for line in (text_of(f) or "").splitlines():
                w = line.split(None, 1)
                if len(w) == 2 and not w[0].startswith("#"):
                    got = eff.get(w[0].lower(), [])
                    alias = {"loglevel": {"verbose"}}
                    ok = any(same(x, w[1]) for x in got) or w[1].lower() in alias.get(w[0].lower(), ()) and got
                    g.check(ok, f"ssh {w[0]} {w[1]}", f"ssh {w[0]} is {' '.join(got) or 'not set'}, Maze sets {w[1]}", bad="WARN")
    # systemd's own daemons: what counts is the last assignment over all drop-ins.
    for f in PK.under("/etc/systemd/", "/usr/lib/systemd/", suffix=".conf"):
        m = re.match(r"/(?:etc|usr/lib)/systemd/((?:system|user)/)?([^/]+)\.d/[^/]+$", f)
        items = ini_items(text_of(f) or "")
        if m and not m[1]:                                  # resolved.conf.d …
            cat = run("systemd-analyze", "cat-config", f"systemd/{m[2]}").out
            now = {(s, k): v for s, k, v in ini_items(cat)}
            for s, k, v in items:
                got = now.get((s, k), "")
                g.check(same(got, v), f"{m[2]} {k}={v}", f"{m[2]} {k} is {got or 'not set'}, Maze sets {v}", bad="WARN")
        elif m:                                             # a unit's drop-in
            unit = m[2]
            user = m[1] == "user/"
            uid = str(USER.pw_uid) if USER else "1000"
            inst = unit.replace("@.", f"@{uid}.") if unit.startswith("user@") else unit.replace("@.", "@x.")
            s = unit_state(inst, user)
            if s.get("LoadState") == "not-found":
                g.info(f"{unit} does not exist here; {os.path.basename(f)} is not needed")
            else:
                g.check(os.path.realpath(f) in s.get("DropInPaths", "") or f in s.get("DropInPaths", ""),
                        f"{unit}: {os.path.basename(f)} is used", f"{unit}: {f} is not used", bad="WARN")
        elif f.endswith("zram-generator.conf"):
            if run("systemd-detect-virt", "--container").rc == 0:
                continue
            z = run("zramctl", "--noheadings", "--raw", "-o", "NAME,ALGORITHM,DISKSIZE,MOUNTPOINT").out
            want = {k: v for _s, k, v in items}
            g.check(want.get("compression-algorithm", "") in z and "[SWAP]" in z, f"zram swap is active: {z.strip()}",
                    f"zram swap is not as configured: {z.strip() or 'no device'}", bad="WARN")
    logind = run("busctl", "get-property", "org.freedesktop.login1", "/org/freedesktop/login1",
                 "org.freedesktop.login1.Manager", "KillUserProcesses").out.strip()
    g.info("logind KillUserProcesses: " + logind.replace("b ", ""))
    if (Path("/etc/NetworkManager/conf.d/99-maze-cloak.conf")).exists() and have("NetworkManager"):
        now = {(s, k): v for s, k, v in ini_items(run("NetworkManager", "--print-config").out)}
        for s, k, v in ini_items(text_of("/etc/NetworkManager/conf.d/99-maze-cloak.conf") or ""):
            got = now.get((s, k), "")
            g.check(same(got, v), f"NetworkManager [{s}] {k}={v}", f"NetworkManager [{s}] {k} is {got or 'not set'}, Maze Cloak sets {v}",
                    bad="WARN")
    sddm: dict[tuple[str, str], str] = {}
    for f in [*sorted(glob.glob("/usr/lib/sddm/sddm.conf.d/*.conf")), *sorted(glob.glob("/etc/sddm.conf.d/*.conf")), "/etc/sddm.conf"]:
        for s, k, v in ini_items(text_of(f) or ""):
            sddm[(s, k)] = v
    for f in PK.under("/etc/sddm.conf.d/"):
        for s, k, v in ini_items(text_of(f) or ""):
            g.check(sddm.get((s, k)) == v, f"login screen [{s}] {k}={v}", f"login screen [{s}] {k} is {sddm.get((s, k))}, Maze sets {v}",
                    bad="INFO")
    g.check(not sddm.get(("Autologin", "User")), "no automatic login", "automatic login is on", bad="WARN")
    env = urun("systemctl", "--user", "show-environment").out
    for f in PK.under("/usr/lib/environment.d/", "/etc/environment.d/", suffix=".conf"):
        for _s, k, v in ini_items(text_of(f) or ""):
            if not env:
                g.skip(f"session variable {k}: no user session")
            else:
                m = re.search(rf"^{re.escape(k)}=(.*)$", env, re.M)
                g.check(m, f"session variable {k} is set", f"session variable {k} is not set (log out and in once)", bad="WARN")


@group("app-settings", "Settings: applications")
def g_appsettings(g: Group) -> None:
    f = "/etc/maze/sentinel.conf"
    if os.path.exists(f):
        items = {k: v.strip("\"'") for _s, k, v in ini_items(text_of(f) or "")}
        for k in ("NOTIFY", "SCAN_INTERVAL", "DEBOUNCE"):
            g.check(items.get(k, "").isdigit(), f"sentinel {k}={items.get(k)}", f"sentinel {k}={items.get(k)!r} is not a number")
        gone = [d for d in items.get("SUID_SCAN_DIRS", "").split() if not os.path.isdir(d)]
        g.check(not gone, "sentinel: every scanned folder exists", "sentinel scans folders that do not exist", gone, "WARN")
    f = "/etc/maze-gaming.conf"
    if os.path.exists(f):
        items = {k: v.strip("\"'") for _s, k, v in ini_items(text_of(f) or "")}
        sched = items.get("MAZE_GAMING_SCX_SCHED", "")
        g.check(not sched or sched == "none" or have(sched), f"gaming scheduler {sched or 'off'} is available",
                f"gaming scheduler {sched} is not installed", bad="WARN")
    if "maze-gaming" in PK.version:
        for _s, k, v in ini_items(text_of("/etc/gamemode.ini") or ""):
            if k in ("start", "end"):
                g.check(os.access(v.split()[0], os.X_OK), f"gamemode {k}: {v}", f"gamemode {k}: {v.split()[0]} is missing")
            else:
                g.info(f"gamemode {k}={v}")
    f = "/etc/qlam/qlamd.toml"
    if os.path.exists(f):
        try:
            conf = tomllib.loads(text_of(f) or "")
            for k, v in conf.items():
                g.info(f"qlam {k} = {v}")
            sock = conf.get("clamd_socket", "")
            g.info("qlam: ClamAV daemon " + ("is running" if os.path.exists(sock) else "is off (optional extra coverage)"))
        except tomllib.TOMLDecodeError as e:
            g.fail(f"{f} is not valid: {e}")
    f = "/etc/maze-cloak/config.json"
    if "maze-cloak" in PK.version:
        try:
            for k, v in json.loads(text_of(f) or "").items():
                g.info(f"cloak {k} = {f'{type(v).__name__} with {len(v)} entries' if isinstance(v, (list, dict)) else v}")
            g.ok("Maze Cloak's configuration is valid")
        except (ValueError, AttributeError) as e:
            g.fail(f"{f} is not valid: {e}")
    if not USER:
        g.skip("per-user settings: no desktop user")
        return
    base = USER.pw_dir + "/.config"
    names = r"(?i)^(maze.*|haze.*|qlam|entropy-shield|sentinai|said360|linux-chan.*|gamemode\.ini)$"
    n, bad, loose = 0, [], []
    for d in sorted(glob.glob(base + "/*") + glob.glob(USER.pw_dir + "/.local/share/*")):
        if not re.match(names, os.path.basename(d)):
            continue
        for root, dirs, fs in os.walk(d):
            if root.count("/") - d.count("/") > 2:
                dirs[:] = []
            for name in fs:
                p = os.path.join(root, name)
                try:
                    st = os.lstat(p)
                    if stat.S_ISREG(st.st_mode) and st.st_uid != USER.pw_uid:
                        loose.append(p)
                    if not name.endswith((".json", ".toml")) or not stat.S_ISREG(st.st_mode) or st.st_size > 4 << 20:
                        continue
                    n += 1
                    data = Path(p).read_text()
                    json.loads(data) if name.endswith(".json") else tomllib.loads(data)
                except (ValueError, UnicodeDecodeError) as e:
                    # Only the kind and the place: the message can quote the file.
                    bad.append(f"{p}: {type(e).__name__}")
                except OSError:
                    pass
    g.check(not bad, f"the user's Maze app settings are readable ({n} files)", "damaged settings files", bad)
    g.check(not loose, "the user's Maze app files belong to the user", "files in the user's folders that belong to someone else",
            loose, "WARN")


@group("desktop-settings", "Settings: desktop defaults, one by one")
def g_desktop(g: Group) -> None:
    for base in ("/usr/share/plasma/look-and-feel", "/usr/share/plasma/plasmoids"):
        for d in glob.glob(base + "/*maze*"):
            g.check(os.path.exists(d + "/metadata.json"), f"{os.path.basename(d)} is installed", f"{d} has no metadata.json")
    if not USER:
        g.skip("desktop settings: no desktop user")
        return
    tot = 0
    for f in PK.under("/etc/xdg/", "/etc/skel/.config/"):
        name = os.path.basename(f)
        if name.endswith((".desktop", ".conf")) or "appletsrc" in name:
            continue
        ship = ini_items(text_of(f) or "")
        mine_p = f"{USER.pw_dir}/.config/{name}"
        if text_of(mine_p) is None:
            g.info(f"{name}: the user has no file of their own; {len(ship)} Maze defaults apply" if f.startswith("/etc/xdg")
                   else f"{name}: not in the user's folder ({len(ship)} Maze defaults)")
            continue
        mine = {(s, k): v for s, k, v in ini_items(text_of(mine_p) or "")}
        for s, k, v in ship:
            tot += 1
            got = mine.get((s, k))
            if got == v:
                g.ok(f"{name} [{s}] {k}: as shipped")
            elif got is None:
                g.info(f"{name} [{s}] {k}: not set by the user, KDE's or Maze's default applies")
            else:
                g.info(f"{name} [{s}] {k}: changed by the user")
    g.info(f"{tot} desktop settings compared; a changed one is the user's choice, not an error")
    lnf = urun("kreadconfig6", "--file", "kdeglobals", "--group", "KDE", "--key", "LookAndFeelPackage").out.strip()
    g.info(f"global theme: {lnf or 'default'}")
    if lnf:
        g.check(any(os.path.isdir(p + lnf) for p in ("/usr/share/plasma/look-and-feel/", USER.pw_dir + "/.local/share/plasma/look-and-feel/")),
                "the chosen global theme is installed", "the chosen global theme is not installed", bad="WARN")


# ── 7. apps ──────────────────────────────────────────────────────────────────
@group("commands", "Commands answer")
def g_commands(g: Group) -> None:
    """Only commands known to print and leave; several apps open a window instead."""
    tmp = user_tmp("cmd")
    table = [
        # package, command, what the output must contain ("" = anything)
        ("maze-tools", ["mazelinux", "--json"], "{"), ("maze-tools", ["mazelinux", "--status"], ""),
        ("maze-tools", ["mazelinux", "--version"], ""), ("maze-tools", ["maze-switchctl", "status"], ""),
        ("maze-tools", ["maze-doctor", "--help"], "maze-doctor"), ("maze-tools", ["maze-selftest", "--help"], "maze-selftest"),
        ("maze-ai", ["maze-ai", "--version"], "VERSION"), ("maze-terminal", ["maze-terminal", "--version"], "VERSION"),
        ("maze-backup", ["maze-backup", "--version"], "VERSION"), ("maze-backup", ["maze-backup", "--list"], ""),
        ("maze-guard", ["maze-guard", "--help"], "maze-guard"), ("maze-cloak", ["maze-cloak", "--status"], "cloak"),
        ("maze-capsule", ["maze-capsule", "--list"], ""), ("maze-scrub", ["maze-scrub", "--help"], "maze-scrub"),
        ("maze-glovebox", ["maze-glovebox", "--list"], ""), ("maze-wallpaper", ["maze-wallpaper", "--list"], ""),
        ("maze-key", ["maze-key", "--help"], "maze-key"), ("maze-gaming", ["maze-gaming", "status"], ""),
        ("hazedrop", ["hazedrop", "--help"], "usage"),
    ]
    try:
        with ThreadPoolExecutor(4) as ex:
            todo = [t for t in table if t[0] in PK.version]

            def one(t):
                cmd = t[1]
                if ROOT and cmd[0] == "maze-switchctl":
                    # The broker refuses callers from a sudo session, on purpose. Ask
                    # the way desktop apps do: from the user's own service manager.
                    cmd = ["systemd-run", "--user", "--pipe", "--wait", "--collect", "--quiet", *cmd]
                    return urun(*cmd, timeout=30)
                return urun(*cmd, timeout=30, env=offscreen(tmp), cwd=tmp)
            done = ex.map(one, todo)
            for (pkg, cmd, want), r in zip(todo, done):
                name = " ".join(cmd)
                if want == "VERSION":
                    want = PK.version[pkg].rsplit("-", 1)[0].split(":")[-1]
                if r.rc == 124:
                    g.fail(f"{name}: no answer within 30 s", r.text[-400:])
                elif r.rc not in (0, 2 if "status" in cmd else 0):
                    g.fail(f"{name}: exit code {r.rc}", r.text[-900:])
                elif want.lower() not in r.text.lower():
                    g.warn(f"{name}: unexpected answer", r.text[:400])
                elif "Traceback" in r.text:
                    g.fail(f"{name}: a Python error in the output", r.text[-900:])
                else:
                    g.ok(name)
        for t in table:
            if t[0] not in PK.version:
                g.skip(f"{' '.join(t[1])}: {t[0]} is not installed")
        for pkg, svc in (("qlam", "org.maze.Qlam1"),):
            if pkg in PK.version:
                r = urun("busctl", "--timeout=10", "call", svc, "/" + svc.replace(".", "/"), svc, "Status")
                g.check(r.rc == 0, f"{svc} answers", f"{svc} does not answer", r.err, "WARN")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# name: (package, import path, code). Each runs as the desktop user in its own
# temporary home and prints "STATE text" lines. All data in them is invented.
APPS: dict[str, tuple[str, str, str]] = {
"Vault: codes and keys": ("maze-vault", "/opt/maze-vault", r'''
from mazevault.core import crypto, totp, generator
rfc = totp.parse("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
say(rfc.code(59) == "287082" and rfc.code(1111111109) == "081804", "one-time codes match RFC 6238")
k = crypto.SymmetricKey.generate()
say(crypto.decrypt(str(crypto.encrypt(b"maze", k)), k) == b"maze", "encrypt and decrypt")
s = str(crypto.encrypt(b"maze", k)); i = s.index("|") + 3
bad = s[:i] + ("A" if s[i] != "A" else "B") + s[i+1:]
try: crypto.decrypt(bad, k); say(False, "a changed ciphertext is refused")
except crypto.CryptoError: say(True, "a changed ciphertext is refused")
try: crypto.check_kdf(crypto.Kdf(0, 10)); say(False, "a too weak key derivation is refused")
except crypto.CryptoError: say(True, "a too weak key derivation is refused")
pw = {generator.password() for _ in range(20)}
say(len(pw) == 20 and all(len(p) >= 12 for p in pw), "password generator")
'''),
"Vault: a whole vault": ("maze-vault", "/opt/maze-vault", r'''
from mazevault.core import vault, items
from mazevault.core.crypto import Kdf
s = vault.create_local("Test", "correct horse battery", Kdf(1, 2, 16, 1))
s.create(items.TYPE_LOGIN, {"name": "Mailbox", "login": {"username": "u", "password": "p4ss-test"}})
info = vault.list_accounts()[0]
disk = "".join(f.read_text(errors="replace") for f in info.dir.rglob("*") if f.is_file())
say("Mailbox" not in disk and "p4ss-test" not in disk, "nothing readable on disk")
try: vault.unlock(info, "wrong"); say(False, "a wrong master password is refused")
except vault.VaultError: say(True, "a wrong master password is refused")
s2 = vault.unlock(info, "correct horse battery")
say([i.name for i in s2.visible()] == ["Mailbox"], "create, save, lock, unlock")
'''),
"Capsule: encrypted folder": ("maze-capsule", "/opt/maze-capsule", r'''
from mazecapsule.core import gocrypt, store
if not gocrypt.available(): say(False, "gocryptfs is installed")
else:
    pw = "maze test passphrase 1"
    c, key = store.create("Test", pw)
    store.verify_password(c, pw); say(True, "a capsule is created and its password works")
    try: store.verify_password(c, "another passphrase"); say(False, "a wrong password is refused")
    except Exception: say(True, "a wrong password is refused")
    say(store.recovery_key(c, pw).replace("-", "").replace(" ", "") == key.replace("-", "").replace(" ", ""), "recovery key")
import os
say(os.path.exists("/dev/fuse"), "FUSE is available")
'''),
"Scrub: metadata removal": ("maze-scrub", "/opt/maze-scrub", r'''
import struct, zlib, pathlib
from mazescrub.core import engine
st = engine.status()
say(st.available, "mat2 is available " + str(st.version), st.reason)
if st.missing: print("INFO optional tools not installed: " + ", ".join(st.missing))
def chunk(t, d): return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
p = pathlib.Path("t.png").resolve()
p.write_bytes(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
  + chunk(b"tEXt", b"Author\0Maze Tester") + chunk(b"IDAT", zlib.compress(b"\0\0\0\0")) + chunk(b"IEND", b""))
r = engine.inspect([p])[0]
say(r.supported and any("Maze Tester" in f.value for f in r.fields), "the author in a test picture is found", r.error)
c = engine.clean([p])[0]
say(c.ok and c.output and b"Maze Tester" not in c.output.read_bytes(), "and removed in the cleaned copy", c.error)
say(b"Maze Tester" in p.read_bytes(), "the original is untouched")
'''),
"Glovebox: sandbox": ("maze-glovebox", "/opt/maze-glovebox", r'''
import shutil, os
from mazeglovebox.core import sandbox, session
say(shutil.which("bwrap"), "bubblewrap is installed")
fd = sandbox.seccomp_filter()
say(fd is not None, "the system call filter is built")
'''),
"Backup: a whole backup": ("maze-backup", "/opt/maze-backup", r'''
import pathlib
from maze_backup import engine
from maze_backup.config import Plan
say(engine.restic_path(), "restic is installed")
print("INFO tools: " + ", ".join(f"{k} {v}" for k, v in dict(engine.tool_versions()).items()))
import subprocess, os
root = pathlib.Path.cwd(); src = root/"src"; src.mkdir(); (src/"a.txt").write_text("maze backup test")
(root/"disk").mkdir()
ctx = engine.Context(Plan(name="t", sources=[str(src)], target={"type": "local", "folder": str(root/"disk"), "path": "repo"}), "test passphrase")
def restic(*a):
    cmd, env = engine._command(ctx, list(a))
    r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60)
    return r.returncode == 0
say(restic("init"), "an encrypted repository is created")
say(restic("backup", str(src)), "a folder is backed up")
engine.check(ctx, "100%"); say(True, "the repository check passes")
engine.restore(ctx, "latest", str(root/"out"), [], lambda *a, **k: None)
back = list((root/"out").rglob("a.txt"))
say(back and back[0].read_text() == "maze backup test", "the file comes back unchanged")
'''),
"Donate: signed addresses": ("maze-donate", "/opt/maze-donate", r'''
from mazedonate.core import addresses
a = addresses.load()
say(a.btc and a.xmr, "the signed address list verifies (" + a.date + ")")
'''),
"Store: package list": ("maze-store", "/opt/maze-store", r'''
from mazestore.core import repo
c = repo.load_local(prefer_cache=False)
say(c.packages, f"{len(c.packages)} packages read from the local list ({c.source})", c.error)
'''),
"Wallpaper: library": ("maze-wallpaper", "/opt/maze-wallpaper", r'''
from mazewallpaper.core import library
w = library.scan_all()
say(w, f"{len(list(w))} wallpapers found")
'''),
"Haze: encryption": ("haze", "/opt/haze", r'''
from haze.crypto.e2e import SessionCrypto
h, c = SessionCrypto(), SessionCrypto(); h.generate_session_key()
w = h.wrap_session_key(c.public_key_b64)
c.unwrap_session_key(h.public_key_b64, w["nonce"], w["ciphertext"])
say(c.decrypt(h.encrypt({"m": "maze"})) == {"m": "maze"}, "key exchange and message")
o = SessionCrypto(); o.generate_session_key()
try: o.decrypt(h.encrypt({"m": "maze"})); say(False, "another key cannot read the message")
except Exception: say(True, "another key cannot read the message")
'''),
"Shared libraries": ("maze-tools", "/usr/local/lib/maze", r'''
import maze_status, maze_ui, maze_i18n
say(True, "Welcome and Control Center find theirs")
'''),
}

PRELUDE = r'''
import sys, traceback
sys.path.insert(0, %r)
def say(ok, text, why=""):
    print(("PASS " if ok else "FAIL ") + text + ((" — " + str(why)) if why and not ok else ""), flush=True)
try:
    exec(compile(sys.stdin.read(), "check", "exec"))
except BaseException as e:
    print("FAIL " + type(e).__name__ + ": " + str(e).replace("\n", " ")[:300])
    for l in traceback.format_exc().splitlines()[-6:]: print("  " + l)
'''


def lines_into(g: Group, prefix: str, r: Result) -> None:
    seen = False
    for line in r.out.splitlines():
        st, _, text = line.partition(" ")
        if st in STATES:
            g.add(st, prefix + text)
            seen = True
        elif seen and line.startswith("  "):
            g.lines[-1][2].append(line.strip())
    if r.rc == 124:
        g.fail(prefix + "did not finish in time", r.err[-500:])
    elif not seen or r.rc:
        g.fail(prefix + f"ended with exit code {r.rc}", r.text[-900:])


@group("apps", "Application functions, tried with invented data", 240)
def g_apps(g: Group) -> None:
    if not USER:
        g.skip("application functions: no desktop user (they are never tried as root)")
        return

    def one(item):
        name, (pkg, path, code) = item
        if pkg not in PK.version:
            return name, None
        tmp = user_tmp("app")
        try:
            py = VENV_PY if os.path.exists(VENV_PY) and path.startswith("/opt/") else sys.executable
            return name, urun(py, "-c", PRELUDE % path, timeout=100, env=offscreen(tmp), stdin=code, cwd=tmp)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    with ThreadPoolExecutor(4) as ex:
        for name, r in ex.map(one, APPS.items()):
            if r is None:
                g.skip(f"{name}: {APPS[name][0]} is not installed")
            else:
                lines_into(g, f"{name}: ", r)


@group("imports", "Every Python module of every app loads", 200)
def g_imports(g: Group) -> None:
    """A missing dependency shows up here, not when the user opens a page."""
    if not USER:
        g.skip("modules: no desktop user")
        return
    roots: dict[str, tuple[str, set[str]]] = {}
    for pkg in PK.maze:
        for f in PK.files.get(pkg, ()):
            m = re.match(r"(/opt/[^/]+|/usr/share/[^/]+|/usr/lib/python3[^/]+/site-packages)/((?:[A-Za-z_]\w*/)+)([A-Za-z_]\w*)\.py$", f)
            if not m or re.search(r"/(tests?|tools|scripts|venv)/", f) or m[3] in ("__main__",):
                continue
            if not os.path.exists(f"{m[1]}/{m[2].split('/')[0]}/__init__.py"):
                continue
            mod = (m[2] + m[3]).replace("/", ".").removesuffix(".__init__")
            roots.setdefault(pkg, (m[1], set()))[1].add(mod)
    code = r'''
import importlib, os
bad = 0; mods = os.environ["MAZE_MODS"].split()
for m in mods:
    try: importlib.import_module(m)
    except SystemExit: print("WARN " + m + ": leaves while loading")
    except BaseException as e:
        bad += 1; print("FAIL " + m + ": " + type(e).__name__ + ": " + str(e).replace("\n", " ")[:200])
if not bad: print("PASS all " + str(len(mods)) + " modules load")
'''

    def one(item):
        pkg, (path, mods) = item
        tmp = user_tmp("imp")
        try:
            env = {**offscreen(tmp), "MAZE_MODS": " ".join(sorted(mods))}
            return pkg, urun(VENV_PY if os.path.exists(VENV_PY) and path.startswith("/opt/") else sys.executable, "-c", PRELUDE % path,
                             timeout=80, env=env, stdin=code, cwd=tmp)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    with ThreadPoolExecutor(3) as ex:
        for pkg, r in ex.map(one, sorted(roots.items())):
            lines_into(g, f"{pkg}: ", r)


# ── 8. what went wrong lately ────────────────────────────────────────────────
@group("logs", "Errors and crashes of Maze components", 60)
def g_logs(g: Group) -> None:
    units = sorted({os.path.basename(f) for f in PK.under("/usr/lib/systemd/system/")
                    if f.count("/") == 5 and f.endswith(".service")})
    if units:
        r = run("journalctl", "-b", "-p", "warning", "-o", "json", "--output-fields=_SYSTEMD_UNIT,MESSAGE", "--no-pager",
                *(f"--unit={u.replace('@.', '@*.')}" for u in units), timeout=40)
        count: dict[tuple[str, str], int] = {}
        for line in r.out.splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            msg = e.get("MESSAGE")
            if isinstance(msg, str):
                key = (e.get("_SYSTEMD_UNIT", "?"), re.sub(r"\d+", "N", msg.splitlines()[0] if msg else "")[:200])
                count[key] = count.get(key, 0) + 1
        top = [f"{n}× {u}: {m}" for (u, m), n in sorted(count.items(), key=lambda x: -x[1])[:25]]
        g.add("INFO" if top else "PASS", f"warnings and errors of Maze services since the start: {sum(count.values())}", top)
        if not ROOT and not {"wheel", "systemd-journal", "adm"} & set(run("id", "-nG").out.split()):
            g.skip("system services' journal: needs root")
    names = r"maze|haze|qlam|entropy|sentinai|said360"
    r = urun("journalctl", "--user", "-b", "-o", "cat", "--no-pager", "-g", "^Traceback|^\\w*Error:", timeout=30)
    errs: dict[str, int] = {}
    for line in r.out.splitlines():
        if re.match(r"\w*Error:", line):
            errs[line[:200]] = errs.get(line[:200], 0) + 1
    g.add("WARN" if errs else "PASS", f"Python errors in the user's journal since the start: {sum(errs.values())}",
          [f"{n}× {m}" for m, n in sorted(errs.items(), key=lambda x: -x[1])])
    # systemd-coredump's own journal entries say which script a crashed python ran.
    r = run("journalctl", "MESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1", "--since=-14days", "-o", "json",
            "--output-fields=COREDUMP_CMDLINE,COREDUMP_EXE,COREDUMP_SIGNAL_NAME", "--no-pager", timeout=40)
    ours: dict[str, int] = {}
    rest: dict[str, int] = {}
    for line in r.out.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        exe, cmdline = str(e.get("COREDUMP_EXE")), str(e.get("COREDUMP_CMDLINE"))
        hit = next((w for w in cmdline.split()[:4] if w in PK.owner or
                    re.match(r"/(opt|usr/(local/)?(bin|lib|share))/[^ ]*(%s)" % names, w)), None)
        if exe in PK.owner or hit and hit != VENV_PY:
            key = f"{hit or exe} {e.get('COREDUMP_SIGNAL_NAME')}"
            ours[key] = ours.get(key, 0) + 1
        else:
            key = os.path.basename(exe) + (" (a script of the user)" if "python" in exe else "")
            rest[key] = rest.get(key, 0) + 1
    g.add("WARN" if ours else "PASS", f"crashes of Maze programs in 14 days: {sum(ours.values())}",
          [f"{v}× {k}" for k, v in ours.items()])
    if rest:
        g.info("crashes of other programs in 14 days",
               [f"{v}× {k}" for k, v in sorted(rest.items(), key=lambda x: -x[1])])


# ── 9. the tools that already exist ──────────────────────────────────────────
TOOL_LINE = re.compile(r"^\s{0,3}\[\s*(OK|info|WARN|FAIL|SKIP|--|INFO|PASS)\s*\]\s*(.*)$", re.I)
TOOL_STATE = {"ok": "PASS", "pass": "PASS", "info": "INFO", "warn": "WARN", "fail": "FAIL", "skip": "SKIP", "--": "INFO"}


def tool(g: Group, cmd: list[str], limit: float) -> None:
    exe = str(BIN / cmd[0]) if (BIN / cmd[0]).exists() else shutil.which(cmd[0])
    if not exe:
        g.skip(f"{cmd[0]} is not installed")
        return
    r = run(exe, *cmd[1:], timeout=limit)
    section, n = "", 0
    for line in r.out.splitlines():
        line = re.sub(r"\x1b\[[0-9;]*m", "", line)
        if re.match(r"\s*(PASS \d+\s+WARN \d|\d+ passed\b|\d+ OK\s+\d+ WARN)", line):
            break                        # the tool's own closing summary repeats its lines
        m = TOOL_LINE.match(line)
        h = re.match(r"^\s*(?:==+|──+|--+|▸|::)\s*(.+?)\s*(?:==+|──+|--+)?\s*$", line)
        if m:
            n += 1
            g.add(TOOL_STATE[m[1].lower()], (f"{section}: " if section else "") + m[2])
        elif h:
            section = re.sub(r"^\d+\w?\.\s*", "", h[1])[:60]
        elif g.lines and n and line.strip() and len(g.lines[-1][2]) < 25:
            g.lines[-1][2].append(line.strip(" |"))
    if r.rc == 124:
        g.fail(f"{cmd[0]} did not finish within {limit:.0f} s; the lines above are what it got to")
    elif not n:
        g.fail(f"{cmd[0]} gave no result (exit code {r.rc})", r.text[-900:])


@group("maze-audit", "maze-audit --deep (installed system against the design)", 1520)
def g_audit(g: Group) -> None:
    if not ROOT:
        g.skip("maze-audit --deep needs root: run `sudo maze-audit --full`")
        return
    tmp = tempfile.mkdtemp(prefix="maze-full-audit-", dir="/var/tmp")   # its own, unmasked report
    try:
        src = ["--src", OPT.src] if OPT.src else []
        tool(g, ["maze-audit", "--deep", "--no-color", "--skip-doctor", "--out", f"{tmp}/report", *src,
                 *(["--lynis"] if OPT.lynis else [])], 1500 if OPT.lynis else 600)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@group("maze-doctor", "maze-doctor (is this machine healthy?)", 320)
def g_doctor(g: Group) -> None:
    tool(g, ["maze-doctor", "--no-color"], 300)


@group("maze-selftest", "maze-selftest (do the security fixes work?)", 320)
def g_selftest(g: Group) -> None:
    tool(g, ["maze-selftest", "--no-color"], 300)


@group("boot-check", "maze-boot-check (will it start next time?)", 130)
def g_bootcheck(g: Group) -> None:
    if not ROOT:
        g.skip("maze-boot-check needs root")
        return
    if not have("maze-boot-check"):
        g.skip("maze-boot-check is not installed")
        return
    r = run("maze-boot-check", "--no-flag", timeout=120)
    g.check(r.rc == 0, "the boot chain is complete and signed", f"maze-boot-check found a problem (exit code {r.rc})", r.text)
    if r.rc == 0:
        g.lines[-1][2].extend(r.text.splitlines()[-25:])


def g_changes(g: Group) -> None:
    """--with-changes: these really do something, and undo it."""
    if ROOT:
        tool(g, ["maze-sandbox-check"], 240)
    else:
        g.skip("maze-sandbox-check needs root")
    if "maze-guard" in PK.version:
        r = urun("maze-guard", "--doctor", timeout=90, env={"QT_QPA_PLATFORM": "offscreen"})
        area = ""
        for line in r.out.splitlines():
            m = re.match(r"\s+\[(\w+)\] (.*)", line)
            if m and m[1] in STATES:
                g.add(m[1], f"Maze Guard, {area}: {m[2]}")
            elif line and not line[0].isspace() and "[" not in line:
                area = line.strip()
        if not g.lines or r.rc == 124:
            g.fail("maze-guard --doctor gave no result", r.text[-600:])


# ── report ───────────────────────────────────────────────────────────────────
def human(sec: float) -> str:
    return f"{int(sec) // 60} min {int(sec) % 60} s" if sec >= 60 else f"{sec:.0f} s"


def compose(groups: list[Group], took: float, red: Redactor) -> str:
    tot = {s: sum(g.count(s) for g in groups) for s in STATES}
    verdict = "PROBLEMS FOUND" if tot["FAIL"] else "WARNINGS ONLY" if tot["WARN"] else "ALL GOOD"
    out = ["Maze Linux — full test report (maze-audit --full)", "=" * 72,
           f"RESULT   {verdict}",
           "         " + "   ".join(f"{s} {tot[s]}" for s in ("PASS", "WARN", "FAIL", "SKIP", "INFO")),
           f"date     {time.strftime('%Y-%m-%d %H:%M')}, took {human(took)}",
           f"rights   {'root' if ROOT else 'normal user — root checks were skipped; `sudo maze-audit --full` tests more'}",
           f"version  maze-tools {PK.version.get('maze-tools', 'not installed')}, kernel {os.uname().release}",
           "privacy  user and computer names, addresses, networks, serial numbers, identifiers,",
           "         file names and keys are replaced by <placeholders>", ""]
    for st, title in (("FAIL", "Needs fixing"), ("WARN", "Worth a look")):
        rows = [(g.title, t) for g in groups for s, t, _d in g.lines if s == st]
        if rows:
            out += [f"{title} ({len(rows)})", "-" * 72]
            for name in dict.fromkeys(n for n, _t in rows):
                out.append(f"  {name}")
                out += [f"    [{st}] {t}" for n, t in rows if n == name]
            out.append("")
    out += ["All parts", "-" * 72, f"  {'':58s}  PASS WARN FAIL SKIP INFO"]
    out += [f"  {g.title[:58]:58s}  " + " ".join(f"{g.count(s):4d}" for s in ("PASS", "WARN", "FAIL", "SKIP", "INFO"))
            for g in groups]
    out += ["", "PASS works · WARN may matter · FAIL broken · SKIP not tried (not installed or",
            "needs root) · INFO a fact, no judgement", "", ""]
    for g in groups:
        out += [f"== {g.title}  ({human(g.seconds)})"]
        for st, t, det in g.lines:
            out.append(f"  [{st}] {t}")
            out += [f"           | {d}" for d in det[:25]]
        out.append("")
    text = red("\n".join(out)) + "\n"
    left = red.leaks(text)
    if left:                                 # mask once more, then drop what still shows
        text = red(text)
        left = red.leaks(text)
    if left:
        text = "\n".join("  <line removed: private data>" if red.leaks(x) else x for x in text.split("\n"))
    text += "Privacy check of this file: " + ("passed" if not red.leaks(text) else "NOT passed: " + ", ".join(red.leaks(text))) + "\n"
    return text


def save(text: str, wanted: str | None) -> str:
    """0600, never over an existing file or through a link; given to the caller."""
    stamp = time.strftime("%Y%m%d-%H%M%S")
    path = wanted or f"/var/tmp/maze-full-report-{stamp}.txt"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
        if ROOT and USER:
            try:
                os.fchown(fh.fileno(), USER.pw_uid, USER.pw_gid)
            except OSError:
                pass                     # stays root's; the report matters more
    return os.path.abspath(path)


HELP = """maze-audit --full — test everything Maze Linux installed and changed

Runs every check Maze has (maze-audit --deep, maze-doctor, maze-boot-check,
maze-selftest) and then goes through each installed Maze package: every file,
service and menu entry, every setting one by one, every app's own functions.
One report comes out, with a summary at the top.

  sudo maze-audit --full          everything (recommended)
  maze-audit --full               without root: root-only checks are skipped

It changes nothing on the system. App functions are tried in a temporary folder
with invented data. Before the report is written, user names, addresses, network
names, serial numbers, identifiers, file names and keys are masked, so it can be
sent to somebody else. Read it once before you send it.

Options:"""


def main() -> int:
    global PK, OPT
    ap = argparse.ArgumentParser(prog="maze-audit --full", description=HELP,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    keys = [k for k, *_ in GROUPS]
    ap.add_argument("--out", metavar="FILE", help="write the report there (default: /var/tmp/maze-full-report-<time>.txt)")
    ap.add_argument("--offline", action="store_true", help="do not use the internet")
    ap.add_argument("--only", metavar="PART[,PART]", help="run only these parts: " + ", ".join(keys))
    ap.add_argument("--with-changes", action="store_true",
                    help="also run the checks that change something for a moment (sandbox probes, Maze Guard's self-check); asks first")
    ap.add_argument("--yes", action="store_true", help="with --with-changes: do not ask")
    ap.add_argument("--lynis", action="store_true", help="also run lynis as part of maze-audit (several minutes)")
    ap.add_argument("--deep", action="store_true", help=argparse.SUPPRESS)      # always on here
    ap.add_argument("--src", metavar="DIR", help="Maze source tree, passed on to maze-audit")
    ap.add_argument("--no-color", action="store_true", help="plain text on the screen")
    OPT = ap.parse_args()
    if not have("pacman"):
        print("maze-audit: pacman not found; this is not a Maze Linux system.", file=sys.stderr)
        return 2
    if OPT.out and os.path.lexists(OPT.out):
        print(f"maze-audit: {OPT.out} already exists; choose another name.", file=sys.stderr)
        return 2
    only = [x.strip() for x in OPT.only.split(",")] if OPT.only else None
    if only and set(only) - set(keys):
        ap.error("unknown part: " + ", ".join(sorted(set(only) - set(keys))))
    if OPT.with_changes and not OPT.yes:
        print("--with-changes starts short-lived test services that try to write to protected places (their\n"
              "test files are removed again), and lets Maze Guard switch its protections on and back off for a\n"
              "moment; a network connection may be interrupted.")
        try:
            if input("Run these checks too? [y/N] ").strip().lower() not in ("y", "yes", "e", "evet"):
                OPT.with_changes = False
        except EOFError:
            OPT.with_changes = False
        if not OPT.with_changes:
            print("Left out.")

    color = sys.stdout.isatty() and not OPT.no_color and "NO_COLOR" not in os.environ
    paint = (lambda c, s: f"\033[{c}m{s}\033[0m") if color else (lambda _c, s: s)
    print(paint("1", "Maze Linux full test") + " — this takes a few minutes; nothing on the system is changed."
          if not OPT.with_changes else paint("1", "Maze Linux full test") + " — with the checks that change something.")
    if not ROOT:
        print("Running without root: root-only checks are skipped. `sudo maze-audit --full` tests more.")
    start = time.time()
    red = Redactor().collect()
    PK = Packages()

    chosen = [x for x in GROUPS if not only or x[0] in only]
    results = {k: Group(t) for k, t, _f, _l in chosen}
    lock = threading.Lock()
    done = [0]

    def work(key, fn, limit) -> None:
        g = results[key]
        t0 = time.time()

        def body():
            try:
                fn(g)
            except Exception as e:  # noqa: BLE001 — one broken check must not stop the rest
                import traceback
                g.fail(f"this part stopped with an error of the test itself: {type(e).__name__}: {e}",
                       traceback.format_exc().splitlines()[-6:])
        th = threading.Thread(target=body, daemon=True)
        th.start()
        th.join(limit)
        if th.is_alive():
            g.fail(f"not finished within {limit} s; the rest of this part is missing")
        g.closed = True
        g.seconds = time.time() - t0
        with lock:
            done[0] += 1
            f, w = g.count("FAIL"), g.count("WARN")
            mark = paint("31", f"{f} FAIL ") if f else ""
            mark += paint("33", f"{w} WARN") if w else ""
            print(f"  [{done[0]:2d}/{len(chosen)}] {g.title}: {mark or paint('32', 'ok')}", flush=True)

    # Longest first; four at a time keeps a laptop usable.
    with ThreadPoolExecutor(4) as ex:
        list(ex.map(lambda x: work(x[0], x[2], x[3]), sorted(chosen, key=lambda x: -x[3])))
    groups = [results[k] for k, *_ in chosen]
    if OPT.with_changes:                     # alone, after everything that only looks
        results["changes"] = g = Group("Checks that change something for a moment")
        chosen.append(("changes", g.title, g_changes, 330))
        work("changes", g_changes, 330)
        groups.append(g)

    text = compose(groups, time.time() - start, red)
    try:
        path = save(text, OPT.out)
    except OSError as e:
        print(f"maze-audit: cannot write {OPT.out or 'the report'}: {e.strerror}", file=sys.stderr)
        if not OPT.out:
            return 2
        try:                             # minutes of work: do not lose it to a bad path
            path = save(text, None)
        except OSError:
            return 2
    print("\n" + text.split("\nAll parts\n")[0].split("\n", 2)[2])
    print(f"Report: {path}\nSend this one file. It is masked, but read it once before you do.")
    fails, warns = (sum(g.count(s) for g in groups) for s in ("FAIL", "WARN"))
    return 1 if fails else 0


def stop(_sig, _frm) -> None:
    for p in list(RUNNING):
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
    print("\nStopped; no report was written.", file=sys.stderr)
    for d in glob.glob("/var/tmp/maze-full-*-*"):
        try:
            if os.path.isdir(d) and os.lstat(d).st_uid in (os.getuid(), USER.pw_uid if USER else -1) \
                    and os.lstat(d).st_mtime >= STARTED - 5:
                shutil.rmtree(d, ignore_errors=True)
        except OSError:
            pass
    os._exit(130)


STARTED = time.time()
if __name__ == "__main__":
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    code = main()
    sys.stdout.flush()
    os._exit(code)              # do not wait for a check that ran past its limit
