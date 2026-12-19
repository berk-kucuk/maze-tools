"""maze_status — shared system / security / AI status helpers for Maze GUI apps.

Imported by both `maze-welcome` and `maze-control-center` (which add
/usr/local/lib/maze to sys.path). Every probe is best-effort and fails soft:
service queries return True (active), False (inactive) or None (unknown / not
installed), so callers can render a neutral state without crashing.
"""
from __future__ import annotations

import glob
import os
import platform
import re
import shutil
import socket
import subprocess
from pathlib import Path

from maze_i18n import tr


def _run(cmd: list[str], timeout: float = 4.0):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception:  # noqa: BLE001
        return None


def service_active(unit: str) -> bool | None:
    r = _run(["systemctl", "is-active", unit])
    if r is None:
        return None
    out = r.stdout.strip()
    if out == "active":
        return True
    if out in ("inactive", "failed", "activating", "deactivating", "reloading"):
        return False
    return None  # unknown / not-found


def service_enabled(unit: str) -> bool | None:
    r = _run(["systemctl", "is-enabled", unit])
    if r is None:
        return None
    out = r.stdout.strip()
    if out in ("enabled", "enabled-runtime", "static", "alias", "indirect", "generated"):
        return True
    if out in ("disabled", "masked", "masked-runtime"):
        return False
    return None


def units_state(units: list[str]) -> dict[str, dict[str, str]]:
    """One `systemctl show` for many units: {unit: {LoadState, ActiveState,
    UnitFileState}}. A unit that is not installed has LoadState=not-found."""
    out: dict[str, dict[str, str]] = {}
    if not units:
        return out
    r = _run(["systemctl", "show", "--no-pager",
              "-p", "Id,LoadState,ActiveState,UnitFileState", "--", *units])
    if r is None or r.returncode not in (0, 1):
        return out
    # Blocks are separated by blank lines, in the order the units were given.
    blocks = r.stdout.strip("\n").split("\n\n")
    for unit, block in zip(units, blocks, strict=False):
        props: dict[str, str] = {}
        for line in block.splitlines():
            k, _, v = line.partition("=")
            props[k] = v
        # Same order as given; Id confirms it (an alias would show its target).
        out[unit] = props
    return out


def _state_of(props: dict[str, str] | None) -> bool | None:
    if not props or props.get("LoadState") != "loaded":
        return None
    act = props.get("ActiveState", "")
    if act == "active":
        return True
    if act in ("inactive", "failed", "activating", "deactivating", "reloading"):
        return False
    return None


SECURITY_SERVICES: list[tuple[str, str]] = [
    ("AppArmor", "apparmor.service"),
    ("firewalld", "firewalld.service"),
    ("auditd", "auditd.service"),
]

# Maze's own defensive services. Listed only where the unit is installed, so a
# machine without (say) Qlam does not show a permanent red row for it.
MAZE_SERVICES: list[tuple[str, str]] = [
    ("Maze Guard", "maze-guard.service"),
    ("Qlam", "qlamd.service"),
    ("Maze Cloak", "maze-cloak.service"),
    ("Maze Sentinel", "maze-sentinel.service"),
]


def security_units() -> list[tuple[str, str]]:
    """Core + installed Maze security units, as (label, unit)."""
    st = units_state([u for _, u in MAZE_SERVICES])
    maze = [(lab, u) for lab, u in MAZE_SERVICES
            if st.get(u, {}).get("LoadState") == "loaded"]
    return SECURITY_SERVICES + maze


def security_status() -> list[tuple[str, str, bool | None]]:
    """[(label, unit, active?)] for the core and installed Maze security services."""
    units = security_units()
    st = units_state([u for _, u in units])
    if not st:  # systemctl show failed: fall back to one query per unit
        return [(label, unit, service_active(unit)) for label, unit in units]
    return [(label, unit, _state_of(st.get(unit))) for label, unit in units]


# ---------------------------------------------------------------------------
# MAC randomisation — the live address first, NetworkManager config second.
# ---------------------------------------------------------------------------
def _nm_conf_files() -> list[Path]:
    """NetworkManager config in the order NM reads it: later files win."""
    files: list[Path] = []
    main = Path("/etc/NetworkManager/NetworkManager.conf")
    for d in ("/usr/lib/NetworkManager/conf.d", "/run/NetworkManager/conf.d",
              "/etc/NetworkManager/conf.d"):
        try:
            files += sorted(Path(d).glob("*.conf"))
        except Exception:  # noqa: BLE001
            pass
    # Same basename in /etc overrides /run overrides /usr/lib.
    by_name: dict[str, Path] = {}
    for f in files:
        by_name[f.name] = f
    ordered = sorted(by_name.values(), key=lambda p: p.name)
    return ([main] if main.exists() else []) + ordered


def mac_config_randomized() -> bool:
    """Whether NetworkManager is configured to randomise the *connected* MAC.

    Parsed as key=value, not searched as text, with later files overriding
    earlier ones as NetworkManager does. Only cloned-mac-address counts:
    scan-rand-mac-address randomises the address used while scanning, not the
    one the access point sees once you are associated.
    """
    final: dict[str, str] = {}
    for f in _nm_conf_files():
        try:
            text = f.read_text(errors="ignore")
        except Exception:  # noqa: BLE001
            continue
        for line in text.splitlines():
            line = line.strip()
            if not line or line[0] in "#;[" or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key, val = key.strip().lower(), val.strip().lower()
            if key in ("wifi.cloned-mac-address", "ethernet.cloned-mac-address"):
                final[key] = val
    return any(v in ("random", "stable") for v in final.values())


def mac_live_randomized(iface: str | None = None) -> bool | None:
    """Whether `iface` (default: the default-route interface) currently uses an
    address other than its burned-in one. None when it cannot be told."""
    iface = iface or default_interface()
    if not iface or "/" in iface:
        return None
    base = Path("/sys/class/net", iface)
    try:
        # Only real Ethernet/Wi-Fi hardware (ARPHRD_ETHER, with a device link).
        if base.joinpath("type").read_text().strip() != "1" \
                or not base.joinpath("device").exists():
            return None
        assign = base.joinpath("addr_assign_type").read_text().strip()
    except Exception:  # noqa: BLE001
        return None
    if assign == "1":  # NET_ADDR_RANDOM
        return True
    if shutil.which("ip"):
        import json
        r = _run(["ip", "-j", "-d", "link", "show", "dev", iface])
        if r and r.returncode == 0:
            try:
                info = json.loads(r.stdout)[0]
            except Exception:  # noqa: BLE001
                info = {}
            perm = (info.get("permaddr") or "").lower()
            cur = (info.get("address") or "").lower()
            if perm and cur:
                return perm != cur
            if cur and assign == "0":  # permanent, and ip shows no permaddr
                return False
    if assign == "0":
        return False
    return None


def mac_randomization_enabled() -> bool:
    """MAC randomisation as the network actually sees it.

    The live default interface decides when it can be read (a Cloak rotation
    or an NM cloned address both show up there); otherwise the NM config.
    """
    live = mac_live_randomized()
    if live is not None:
        return live
    return mac_config_randomized()


def secure_boot_status() -> bool | None:
    """UEFI Secure Boot state.

    True  → enabled, False → disabled (UEFI present), None → not applicable
    (legacy BIOS) or undeterminable. Reads the firmware SecureBoot EFI variable
    directly (a 4-byte attribute header followed by one data byte: 1 = on); falls
    back to `mokutil --sb-state` when that is not readable.
    """
    if not os.path.exists("/sys/firmware/efi"):
        return None  # legacy BIOS boot — Secure Boot does not apply
    try:
        for path in glob.glob("/sys/firmware/efi/efivars/SecureBoot-*"):
            data = Path(path).read_bytes()
            if len(data) >= 5:
                return data[4] == 1
    except Exception:  # noqa: BLE001
        pass
    if shutil.which("mokutil"):
        r = _run(["mokutil", "--sb-state"])
        if r and r.returncode == 0:
            low = r.stdout.lower()
            if "enabled" in low:
                return True
            if "disabled" in low:
                return False
    return None


def secure_boot_chain_signed() -> bool | None:
    """Whether the installed boot chain is actually validly signed right now.

    Distinct from secure_boot_status() (is SB toggled on in firmware): this
    checks whether grubx64.efi — the UKI shim chainloads — verifies against
    this machine's own MOK cert, regardless of whether SB happens to be
    enabled at the moment. A machine can have SB off today and on tomorrow;
    if signing silently failed at install time (or drifted since), the user
    should see that BEFORE they flip the firmware toggle and get a boot
    failure, not after.

    Returns None (not applicable / not shown) when this machine never had
    Maze's per-machine Secure Boot key set up (BIOS install, or shim missing
    on the live medium) — same convention as secure_boot_status().
    """
    keydir = Path("/var/lib/maze-secureboot")
    if not (keydir / "MOK.crt").exists():
        return None
    if not shutil.which("sbverify"):
        return None
    esp = None
    r = _run(["bootctl", "--print-esp-path"])
    if r and r.returncode == 0 and r.stdout.strip():
        esp = r.stdout.strip()
    if not esp or not os.path.isdir(esp):
        for cand in ("/efi", "/boot"):
            if os.path.isdir(os.path.join(cand, "EFI")):
                esp = cand
                break
    if not esp:
        return None
    boot_dir = os.path.join(esp, "EFI", "BOOT")
    # maze-secureboot >= 3.0: shim starts the signed boot menu in \EFI\maze.
    maze_menu = os.path.join(esp, "EFI", "maze", "grubx64.efi")
    if os.access(os.path.join(esp, "EFI", "maze"), os.R_OK | os.X_OK) \
            and os.path.exists(maze_menu) \
            and not os.path.exists(os.path.join(boot_dir, "grubx64.efi.maze-kver")):
        r = _run(["sbverify", "--cert", str(keydir / "MOK.crt"), maze_menu])
        if r is None:
            return None
        return r.returncode == 0
    # The ESP is usually mounted root-only (fmask/dmask=0077). Unreadable is
    # "cannot tell", not "unsigned": reporting False here put a FAILED boot
    # chain in every unprivileged view (Welcome, Control Center, mazelinux).
    if not os.access(boot_dir, os.R_OK | os.X_OK):
        return None
    grub = os.path.join(boot_dir, "grubx64.efi")
    if not os.path.exists(grub):
        return False
    r = _run(["sbverify", "--cert", str(keydir / "MOK.crt"), grub])
    if r is None:
        return None
    return r.returncode == 0


def tor_status() -> bool | None:
    return service_active("tor.service")


def ollama_status() -> bool | None:
    return service_active("ollama.service")


def ollama_models() -> list[str] | None:
    """Installed Ollama model names, or None if Ollama is unavailable."""
    if not shutil.which("ollama"):
        return None
    r = _run(["ollama", "list"], timeout=5)
    if r is None or r.returncode != 0:
        return None
    models: list[str] = []
    for line in r.stdout.strip().splitlines()[1:]:  # skip header row
        parts = line.split()
        if parts:
            models.append(parts[0])
    return models


def _cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except Exception:  # noqa: BLE001
        pass
    return platform.processor() or "Unknown CPU"


def _mem_total() -> str:
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal"):
                kib = int(line.split()[1])
                return f"{kib / 1024 / 1024:.1f} GiB RAM"
    except Exception:  # noqa: BLE001
        pass
    return "Unknown RAM"


def _root_disk() -> str:
    try:
        st = os.statvfs("/")
        total = st.f_blocks * st.f_frsize
        free = st.f_bavail * st.f_frsize
        used = total - free
        return f"{used / 1e9:.0f} / {total / 1e9:.0f} GB disk"
    except Exception:  # noqa: BLE001
        return ""


def _gpu_model_from_vendor() -> str:
    vmap = {"0x10de": "NVIDIA GPU", "0x1002": "AMD GPU", "0x8086": "Intel GPU"}
    try:
        for card in sorted(glob.glob("/sys/class/drm/card[0-9]")):
            vid = Path(card, "device", "vendor")
            if vid.exists():
                return vmap.get(vid.read_text().strip().lower(), "GPU")
    except Exception:  # noqa: BLE001
        pass
    return "GPU"


def gpu_info() -> tuple[str, str]:
    """Best-effort (model, kernel_driver) of the primary GPU."""
    model, driver = "", ""
    try:
        for card in sorted(glob.glob("/sys/class/drm/card[0-9]")):
            link = os.path.join(card, "device", "driver")
            if os.path.exists(link):
                driver = os.path.basename(os.path.realpath(link))
                break
    except Exception:  # noqa: BLE001
        pass
    if shutil.which("lspci"):
        import shlex
        r = _run(["lspci", "-mm"])
        if r and r.returncode == 0:
            for line in r.stdout.splitlines():
                try:
                    parts = shlex.split(line)
                except ValueError:
                    continue
                if len(parts) < 4:
                    continue
                cls = parts[1].lower()
                if "vga" in cls or "3d" in cls or "display" in cls:
                    dev = parts[3]
                    if "[" in dev and "]" in dev:  # marketing name in brackets
                        dev = dev[dev.find("[") + 1: dev.rfind("]")]
                    model = dev
                    break
    if not model:
        model = _gpu_model_from_vendor()
    return model, driver


def nvidia_gpu_asleep() -> bool:
    """True when every NVIDIA GPU is runtime-suspended (PCI D3).

    nvidia-smi wakes a sleeping dGPU, so a laptop with Optimus graphics would
    never power its GPU down while a dashboard polls it. Callers skip
    nvidia-smi when this is True.
    """
    found = False
    try:
        for dev in glob.glob("/sys/bus/pci/devices/*"):
            try:
                if Path(dev, "vendor").read_text().strip().lower() != "0x10de":
                    continue
                if not Path(dev, "class").read_text().strip().startswith("0x03"):
                    continue
            except Exception:  # noqa: BLE001
                continue
            found = True
            st = Path(dev, "power", "runtime_status")
            if not st.exists() or st.read_text().strip() != "suspended":
                return False
    except Exception:  # noqa: BLE001
        return False
    return found


def gpu_temperature() -> str | None:
    """Primary-GPU temperature as e.g. "62 °C", best-effort.

    Reads the DRM hwmon node (amdgpu / i915 expose temp1_input in millidegrees);
    falls back to `nvidia-smi` because the NVIDIA kernel driver does NOT publish a
    hwmon temperature (so KDE's thermal monitor / `gpu/all/temperature` show
    nothing), yet NVML still reports it. Returns None when no sensor is available.
    """
    try:
        for node in sorted(glob.glob(
                "/sys/class/drm/card[0-9]/device/hwmon/hwmon*/temp1_input")):
            raw = Path(node).read_text().strip()
            if raw:
                return f"{int(raw) / 1000:.0f} °C"
    except Exception:  # noqa: BLE001
        pass
    if shutil.which("nvidia-smi") and not nvidia_gpu_asleep():
        r = _run(["nvidia-smi", "--query-gpu=temperature.gpu",
                  "--format=csv,noheader,nounits"])
        if r and r.returncode == 0:
            val = r.stdout.strip().splitlines()[0].strip() if r.stdout.strip() else ""
            if val.isdigit():
                return f"{val} °C"
    return None


def system_facts() -> list[tuple[str, str]]:
    """Best-effort live system information as (icon-name, value) pairs.

    The first element is a freedesktop icon name (resolved against the active
    icon theme by the GUI); callers that only need text ignore it.
    """
    def clip(text: str, n: int = 34) -> str:
        return text if len(text) <= n else text[: n - 1] + "…"

    de = (
        os.environ.get("XDG_CURRENT_DESKTOP")
        or os.environ.get("DESKTOP_SESSION")
        or "Plasma"
    )
    session = os.environ.get("XDG_SESSION_TYPE", "")
    if session:
        de = f"{de} ({session})"

    gpu_model, gpu_driver = gpu_info()
    gpu_temp = gpu_temperature()
    disk = _root_disk()

    facts: list[tuple[str, str]] = [
        ("cpu", clip(_cpu_model())),
        ("video-display", clip(gpu_model)),
        ("application-x-sharedlib",
         tr("{driver} driver").format(driver=gpu_driver) if gpu_driver
         else tr("GPU driver: unknown")),
    ]
    if gpu_temp:
        facts.append(("temperature-normal", f"GPU {gpu_temp}"))
    facts.append(("memory", _mem_total()))
    if disk:
        facts.append(("drive-harddisk-root", disk))
    facts += [
        ("utilities-system-monitor", f"Kernel {platform.release()}"),
        ("preferences-desktop-display", de),
    ]
    return facts


def system_summary() -> str:
    lines = ["Maze Linux — system information", ""]
    lines += [f"• {value}" for _, value in system_facts()]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Live metrics (for the Control Center dashboard) — all read-only, no privilege.
# ---------------------------------------------------------------------------
_prev_cpu: tuple[int, int] | None = None


def cpu_usage_percent() -> float:
    """Whole-system CPU busy % from the delta between two /proc/stat samples.

    Stateful: the first call primes the baseline and returns 0.0; subsequent
    calls (e.g. from a refresh timer) return the real utilisation since the
    previous call.
    """
    global _prev_cpu
    try:
        with open("/proc/stat") as f:
            # user nice system idle iowait irq softirq steal — guest and
            # guest_nice (fields 9/10) are already included in user/nice, so
            # summing them too counted a busy VM's time twice.
            nums = [int(x) for x in f.readline().split()[1:9]]
        idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
        total = sum(nums)
        if _prev_cpu is not None:
            dt = total - _prev_cpu[0]
            di = idle - _prev_cpu[1]
            _prev_cpu = (total, idle)
            return max(0.0, min(100.0, 100.0 * (dt - di) / dt)) if dt > 0 else 0.0
        _prev_cpu = (total, idle)
    except Exception:  # noqa: BLE001
        pass
    return 0.0


def mem_usage() -> tuple[float, float, float]:
    """(used_GiB, total_GiB, percent) of physical memory."""
    try:
        info: dict[str, int] = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, val = line.partition(":")
            info[key] = int(val.split()[0])  # kB
        total = info["MemTotal"]
        avail = info.get("MemAvailable", info.get("MemFree", 0))
        used = total - avail
        g = 1024 * 1024
        return (used / g, total / g, 100.0 * used / total if total else 0.0)
    except Exception:  # noqa: BLE001
        return (0.0, 0.0, 0.0)


def disk_usage() -> tuple[float, float, float]:
    """(used_GB, total_GB, percent) of the root filesystem."""
    try:
        st = os.statvfs("/")
        total = st.f_blocks * st.f_frsize
        free = st.f_bavail * st.f_frsize
        used = total - free
        return (used / 1e9, total / 1e9, 100.0 * used / total if total else 0.0)
    except Exception:  # noqa: BLE001
        return (0.0, 0.0, 0.0)


def cpu_temperature() -> float | None:
    """CPU package temperature in °C, best-effort across common hwmon drivers."""
    preferred = ("k10temp", "zenpower", "coretemp", "acpitz")
    try:
        named: dict[str, str] = {}
        for hw in glob.glob("/sys/class/hwmon/hwmon*"):
            name_f = Path(hw, "name")
            if name_f.exists():
                named[name_f.read_text().strip()] = hw
        for drv in preferred:
            hw = named.get(drv)
            if not hw:
                continue
            inputs = sorted(glob.glob(hw + "/temp*_input"))
            if inputs:
                return int(Path(inputs[0]).read_text().strip()) / 1000.0
    except Exception:  # noqa: BLE001
        pass
    return None


def gpu_usage_percent() -> float | None:
    """GPU utilisation %, via amdgpu sysfs or nvidia-smi. None if unavailable."""
    try:
        for busy in glob.glob(
                "/sys/class/drm/card[0-9]/device/gpu_busy_percent"):
            return float(Path(busy).read_text().strip())
    except Exception:  # noqa: BLE001
        pass
    if shutil.which("nvidia-smi"):
        if nvidia_gpu_asleep():
            return 0.0  # powered down: idle by definition, and do not wake it
        r = _run(["nvidia-smi", "--query-gpu=utilization.gpu",
                  "--format=csv,noheader,nounits"])
        if r and r.returncode == 0 and r.stdout.strip():
            val = r.stdout.strip().splitlines()[0].strip()
            if val.isdigit():
                return float(val)
    return None


def live_metrics() -> list[dict]:
    """Dashboard meters: list of {key,label,icon,percent,detail}."""
    mu, mt, mp = mem_usage()
    du, dt, dp = disk_usage()
    metrics = [
        {"key": "cpu", "label": tr("CPU"), "icon": "cpu",
         "percent": cpu_usage_percent(), "detail": None},
        {"key": "mem", "label": tr("Memory"), "icon": "memory",
         "percent": mp, "detail": f"{mu:.1f} / {mt:.1f} GiB"},
        {"key": "disk", "label": tr("Disk"), "icon": "drive-harddisk-root",
         "percent": dp, "detail": f"{du:.0f} / {dt:.0f} GB"},
    ]
    gu = gpu_usage_percent()
    if gu is not None:
        metrics.append({"key": "gpu", "label": tr("GPU"), "icon": "video-display",
                        "percent": gu,
                        "detail": tr("Sleeping") if nvidia_gpu_asleep() else None})
    ct = cpu_temperature()
    if ct is not None:
        metrics[0]["detail"] = f"{ct:.0f} °C"
    return metrics


# ---------------------------------------------------------------------------
# Network & anonymity (read-only; no external requests — local probes only).
# ---------------------------------------------------------------------------
def local_ip() -> str | None:
    """Primary outbound IPv4 address (no traffic is sent — UDP connect only)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("1.1.1.1", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:  # noqa: BLE001
        return None


def default_interface() -> str | None:
    """Interface backing the default route, from /proc/net/route."""
    try:
        for line in Path("/proc/net/route").read_text().splitlines()[1:]:
            f = line.split()
            if len(f) >= 2 and f[1] == "00000000":  # destination 0.0.0.0
                return f[0]
    except Exception:  # noqa: BLE001
        pass
    return None


def wifi_ssid() -> str | None:
    if shutil.which("iwgetid"):
        r = _run(["iwgetid", "-r"])
        if r and r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    return None


_VPN_PREFIXES = ("tun", "wg", "proton", "pvpn", "mullvad", "nordlynx", "ivpn")
# Kill-switch / leak-guard dummies some VPN clients keep up while disconnected.
_VPN_NOT = ("pvpnksintrf", "ipv6leakintrf")
_IFF_UP = 0x1
_ARPHRD_NONE = 65534  # tun and WireGuard


def _iface_up(iface: str) -> bool:
    try:
        flags = int(Path("/sys/class/net", iface, "flags").read_text().strip(), 16)
    except Exception:  # noqa: BLE001
        return False
    return bool(flags & _IFF_UP)


def _iface_has_route(iface: str) -> bool:
    """Whether any route (any table) goes out through `iface`."""
    r = _run(["ip", "-o", "route", "show", "table", "all", "dev", iface])
    if r is None or r.returncode != 0:
        return True  # cannot tell: do not demote an up tunnel
    return any(line.strip() and not line.startswith(("local ", "broadcast ",
                                                    "multicast ", "fe80"))
               for line in r.stdout.splitlines())


def _iface_routes_traffic(iface: str) -> bool:
    """Whether `iface` has a route someone added (default, pushed or static
    routes), not only the ones the kernel creates for its own address. An
    installed-but-idle VPN client keeps its tunnel up with an address and
    nothing else (seen: obscuravpn idle next to an active wg0-mullvad)."""
    r = _run(["ip", "-o", "route", "show", "table", "all", "dev", iface])
    if r is None or r.returncode != 0:
        return True  # cannot tell: do not demote an up tunnel
    for line in r.stdout.splitlines():
        line = line.strip()
        if not line or line.startswith(("local ", "broadcast ", "multicast ", "fe80")):
            continue
        if " proto kernel" in f" {line}":
            continue
        return True
    return False


def _internet_dev() -> str | None:
    """The interface traffic to the internet leaves through (IPv4, then v6)."""
    for probe in ("1.1.1.1", "2606:4700:4700::1111"):
        dev = _route_dev(probe)
        if dev:
            return dev
    return None


def vpn_interfaces() -> list[str]:
    """Every VPN tunnel that is up and carries at least one route.

    A name alone is not enough: a WireGuard interface that was brought down
    still exists, and tap devices belong to VMs, not VPNs. The tunnel must be
    administratively up (IFF_UP — WireGuard always reports operstate
    "unknown", so operstate cannot be used) and carry at least one route.
    """
    try:
        names = sorted(os.listdir("/sys/class/net"))
    except Exception:  # noqa: BLE001
        return []
    found: list[str] = []
    for iface in names:
        low = iface.lower()
        if low.startswith(_VPN_NOT):
            continue
        try:
            typ = int(Path("/sys/class/net", iface, "type").read_text().strip())
        except Exception:  # noqa: BLE001
            typ = -1
        if not (low.startswith(_VPN_PREFIXES) or typ == _ARPHRD_NONE):
            continue
        if typ not in (_ARPHRD_NONE, 1):  # tunnel, or a named Ethernet-type VPN
            continue
        if not _iface_up(iface):
            continue
        if not _iface_has_route(iface):
            continue
        found.append(iface)
    return found


def vpn_active() -> tuple[bool, str | None]:
    """(active?, interface) for the VPN that really carries traffic.

    Several VPN clients can keep a tunnel up at once. The one the internet
    route goes through wins; else one with routes beyond the kernel's own;
    else (old behaviour) the first tunnel that is up with any route.
    """
    tunnels = vpn_interfaces()
    if not tunnels:
        return (False, None)
    dev = _internet_dev()
    if dev in tunnels:
        return (True, dev)
    for iface in tunnels:
        if _iface_routes_traffic(iface):
            return (True, iface)
    return (True, tunnels[0])


def tor_socks_reachable() -> bool:
    """Whether Tor's SOCKS proxy (127.0.0.1:9050) is accepting connections."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.4)
        rc = s.connect_ex(("127.0.0.1", 9050))
        s.close()
        return rc == 0
    except Exception:  # noqa: BLE001
        return False


def _strip_dns(entry: str) -> str:
    # resolvectl prints "1.1.1.1#cloudflare-dns.com" for DoT server names.
    return entry.split("#", 1)[0]


def _resolvectl_links(verb: str) -> dict[str, list[str]]:
    """Parse `resolvectl <verb>` into {"Global" | iface: [values]}."""
    out: dict[str, list[str]] = {}
    r = _run(["resolvectl", verb])
    if r is None or r.returncode != 0:
        return out
    for line in r.stdout.splitlines():
        if ":" not in line:
            continue
        head, _, rest = line.partition(":")
        head = head.strip()
        if head == "Global":
            key = "Global"
        elif "(" in head and head.endswith(")"):
            key = head[head.rfind("(") + 1:-1]
        else:
            continue
        out[key] = rest.split()
    return out


def _route_dev(addr: str) -> str | None:
    r = _run(["ip", "-o", "route", "get", addr])
    if r is None or r.returncode != 0:
        return None
    f = r.stdout.split()
    return f[f.index("dev") + 1] if "dev" in f and f.index("dev") + 1 < len(f) else None


def dns_status() -> dict:
    """Which resolvers this machine really uses, and whether they bypass a VPN.

    With systemd-resolved, a link carrying the `~.` routing domain receives
    every query; otherwise the global servers and every link with
    DefaultRoute=yes do. resolved binds each query to its link, so a server
    listed on the physical link while a VPN is up is a DNS leak (unless a
    firewall drops it). Without resolved, resolv.conf's servers are checked
    against the routing table.

    Returns {"servers": [...], "links": {iface: [...]}, "leak": bool | None,
    "leak_via": [iface, ...]}. leak is None when no VPN is up.
    """
    vpn_on, _vpn_if = vpn_active()
    # A query sent into any VPN tunnel that is up is not a leak; only the
    # physical (or other non-VPN) links are.
    tunnels = set(vpn_interfaces()) if vpn_on else set()
    res: dict = {"servers": [], "links": {}, "leak": None, "leak_via": []}
    stub = False
    try:
        conf = Path("/etc/resolv.conf").read_text()
        stub = any(ln.split()[1:2] in (["127.0.0.53"], ["127.0.0.54"])
                   for ln in conf.splitlines() if ln.startswith("nameserver"))
    except Exception:  # noqa: BLE001
        conf = ""
    used: list[tuple[str, str]] = []  # (server, via-link or "")
    if stub and shutil.which("resolvectl"):
        dns = {k: [_strip_dns(x) for x in v] for k, v in _resolvectl_links("dns").items()}
        dom = _resolvectl_links("domain")
        dflt = _resolvectl_links("default-route")
        res["links"] = {k: v for k, v in dns.items() if v and k != "Global"}
        catch_all = [k for k, v in dom.items() if "~." in v and dns.get(k)]
        if catch_all:
            links = catch_all
        else:
            links = ["Global"] + [k for k in dns if k != "Global"
                                  and (dflt.get(k, ["yes"]) or ["yes"])[0] == "yes"]
        for k in links:
            for srv in dns.get(k, []):
                used.append((srv, "" if k == "Global" else k))
    else:
        for ln in conf.splitlines():
            if ln.startswith("nameserver") and len(ln.split()) > 1:
                used.append((ln.split()[1], ""))
    seen: list[str] = []
    for srv, _via in used:
        if srv not in seen:
            seen.append(srv)
    res["servers"] = seen
    if vpn_on:
        leak_via: list[str] = []
        for srv, via in used:
            dev = via or _route_dev(srv)
            if dev and dev not in tunnels and dev != "lo" and dev not in leak_via:
                leak_via.append(dev)
        res["leak"] = bool(leak_via)
        res["leak_via"] = leak_via
    return res


def dns_servers() -> list[str]:
    """The resolvers queries actually go to (see dns_status)."""
    return dns_status()["servers"]


def network_info() -> list[tuple[str, str, bool | None]]:
    """(label, value, good?) rows for the network/anonymity panel."""
    rows: list[tuple[str, str, bool | None]] = []
    iface = default_interface()
    ip = local_ip()
    rows.append((tr("Local IP"), ip or "—", None))
    rows.append((tr("Interface"), iface or "—", None))
    ssid = wifi_ssid()
    if ssid:
        rows.append((tr("Wi-Fi"), ssid, None))
    vpn_on, vpn_if = vpn_active()
    rows.append((tr("VPN"),
                 tr("Connected ({iface})").format(iface=vpn_if) if vpn_on
                 else tr("Not connected"), vpn_on))
    tor = tor_socks_reachable()
    rows.append((tr("Tor"),
                 tr("Reachable (127.0.0.1:9050)") if tor else tr("Not running"),
                 tor))
    mac = mac_randomization_enabled()
    rows.append((tr("MAC randomisation"),
                 tr("Enabled") if mac else tr("Disabled"), mac))
    ds = dns_status()
    if ds["servers"]:
        rows.append((tr("DNS"), ", ".join(ds["servers"][:3]), None))
    if ds["leak"] is not None:
        rows.append((tr("DNS leak"),
                     tr("Queries bypass the VPN via {iface}").format(
                         iface=", ".join(ds["leak_via"])) if ds["leak"]
                     else tr("None — DNS goes through the VPN"),
                     not ds["leak"]))
    return rows


# ---------------------------------------------------------------------------
# Security hardening posture — checklist + score.
# ---------------------------------------------------------------------------
_SYSCTL_FILES = ("/etc/sysctl.d/99-maze-hardening.conf", "/etc/sysctl.d/99-maze.conf")


def sysctl_hardening_check() -> tuple[bool | None, list[str]]:
    """(applied?, [mismatching keys]) for Maze's sysctl hardening.

    Compares every key of the shipped file with the live /proc/sys value, so a
    later drop-in or a manual `sysctl -w` that undoes a setting is caught.
    Keys the user cannot read are skipped. None when no file is installed.
    """
    files = [p for p in _SYSCTL_FILES if Path(p).exists()]
    if not files:
        return (None, [])
    bad: list[str] = []
    compared = 0
    for p in files:
        try:
            lines = Path(p).read_text(errors="ignore").splitlines()
        except Exception:  # noqa: BLE001
            continue
        for line in lines:
            line = line.strip()
            if not line or line[0] in "#;" or "=" not in line:
                continue
            key, _, want = line.partition("=")
            key = key.strip().lstrip("-")
            if not key or "*" in key:
                continue
            node = Path("/proc/sys", *key.split("."))
            try:
                cur = node.read_text()
            except Exception:  # noqa: BLE001
                continue
            compared += 1
            if " ".join(cur.split()) != " ".join(want.split()):
                bad.append(key)
    if compared == 0:
        return (None, [])
    return (not bad, bad)


def _vpn_app() -> str | None:
    for app in ("mullvad-vpn", "protonvpn-app", "protonvpn"):
        if shutil.which(app):
            return app
    return None


def hardening_details() -> list[dict]:
    """The hardening checklist with an explanation and a fix for each item.

    Each entry: {"id", "label", "ok": bool, "why": str, "fix": {...}} where
    fix["kind"] is "units" (start + enable through polkit), "open" (launch an
    app), "command" (copy a command) or "none".
    """
    out: list[dict] = []
    why_units = {
        "apparmor.service": tr("AppArmor confines programs to the files and "
                               "capabilities they need, so a compromised app "
                               "cannot read the rest of your system."),
        "firewalld.service": tr("The firewall blocks unsolicited connections "
                                "from the network to services on this machine."),
        "auditd.service": tr("auditd records security-relevant events; Maze "
                             "Sentinel's watches depend on it."),
        "maze-guard.service": tr("Maze Guard watches the network for MITM, "
                                 "rogue devices and firewall changes."),
        "qlamd.service": tr("Qlam scans downloads and files for malware in the "
                            "background."),
        "maze-cloak.service": tr("Maze Cloak rotates your MAC address so "
                                 "networks cannot track this device."),
        "maze-sentinel.service": tr("Maze Sentinel alerts you when sensitive "
                                    "system files change."),
    }
    for label, unit, state in security_status():
        out.append({
            "id": unit, "label": tr("{label} active").format(label=label),
            "ok": state is True, "why": why_units.get(unit, ""),
            "fix": {"kind": "units", "units": [unit]},
        })
    sb = secure_boot_status()
    if sb is not None:
        out.append({
            "id": "secureboot", "label": tr("Secure Boot enabled"), "ok": sb is True,
            "why": tr("Secure Boot stops a tampered bootloader or kernel from "
                      "starting. It is switched on in the firmware setup."),
            "fix": {"kind": "command", "command": "systemctl reboot --firmware-setup"},
        })
    sb_signed = secure_boot_chain_signed()
    if sb_signed is not None:
        out.append({
            "id": "sbchain", "label": tr("Secure Boot chain validly signed"),
            "ok": sb_signed is True,
            "why": tr("If the boot files are not signed with this machine's key, "
                      "turning Secure Boot on will stop the system from booting."),
            "fix": {"kind": "command", "command": "sudo maze-doctor"},
        })
    out.append({
        "id": "mac", "label": tr("MAC randomisation"),
        "ok": mac_randomization_enabled(),
        "why": tr("A random MAC address stops Wi-Fi networks and shops from "
                  "recognising this device each time it connects."),
        "fix": ({"kind": "open", "app": "maze-cloak"} if shutil.which("maze-cloak")
                else {"kind": "none"}),
    })
    sysctl_ok, bad = sysctl_hardening_check()
    why = tr("Kernel and network settings that block common exploits and "
             "spoofed traffic.")
    if bad:
        why += " " + tr("Not in effect: {keys}").format(keys=", ".join(bad[:4]))
    out.append({
        "id": "sysctl", "label": tr("Kernel/network hardening (sysctl)"),
        "ok": sysctl_ok is True, "why": why,
        "fix": {"kind": "command", "command": "sudo sysctl --system"},
    })
    # Only a VPN counts here. Tor's SOCKS port is up on every Maze machine (the
    # service is enabled for the apps that use it), but it carries only traffic
    # from programs explicitly pointed at it — counting it made this check pass
    # on every machine while everything else went out in the clear. Tor keeps
    # its own row in network_info().
    vpn_on, _vpn_if = vpn_active()
    app = _vpn_app()
    out.append({
        "id": "vpn", "label": tr("VPN active"), "ok": vpn_on,
        "why": tr("A VPN hides your traffic and real IP address from the local "
                  "network and your internet provider."),
        "fix": {"kind": "open", "app": app} if app else {"kind": "none"},
    })
    if vpn_on:
        ds = dns_status()
        out.append({
            "id": "dnsleak", "label": tr("No DNS leak"), "ok": ds["leak"] is False,
            "why": tr("DNS queries that bypass the VPN reveal every site you "
                      "visit to the local network."),
            "fix": {"kind": "open", "app": app} if app else {"kind": "none"},
        })
    return out


def hardening_report() -> tuple[list[tuple[str, bool]], int]:
    """([(check, passed)], score_percent) summarising the security posture."""
    details = hardening_details()
    checks = [(d["label"], bool(d["ok"])) for d in details]
    passed = sum(1 for _, ok in checks if ok)
    score = round(100 * passed / len(checks)) if checks else 0
    return (checks, score)


def score_of(details: list[dict]) -> int:
    return round(100 * sum(1 for d in details if d["ok"]) / len(details)) if details else 0


# ---------------------------------------------------------------------------
# Maze components, packages and system health (all read-only, unprivileged).
# ---------------------------------------------------------------------------
def package_versions(pkgs: list[str]) -> dict[str, str]:
    """{pkg: version} for the installed ones (one pacman call)."""
    out: dict[str, str] = {}
    if not pkgs or not shutil.which("pacman"):
        return out
    r = _run(["pacman", "-Q", "--", *pkgs])
    if r is None:
        return out
    for line in r.stdout.splitlines():
        f = line.split()
        if len(f) == 2:
            out[f[0]] = f[1]
    return out


def _parse_colon_block(text: str, stop: str | None = None) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if stop and line.strip().startswith(stop):
            break
        if ":" in line:
            k, _, v = line.partition(":")
            if k.strip():
                out[k.strip()] = v.strip()
    return out


def cloak_status() -> dict[str, str] | None:
    """`maze-cloak --status` as {key: value}, or None when Cloak is absent."""
    if not shutil.which("maze-cloak"):
        return None
    r = _run(["maze-cloak", "--status"], timeout=6)
    if r is None or r.returncode != 0:
        return None
    return _parse_colon_block(r.stdout, stop="interfaces")


def killswitch_status() -> dict[str, str] | None:
    """Hardware kill switches: {device: on|off|none} (on = device allowed)."""
    if not shutil.which("maze-killswitch"):
        return None
    r = _run(["maze-killswitch", "status"], timeout=4)
    if r is None or r.returncode != 0:
        return None
    f = r.stdout.split()
    if not f or f[0] != "OK":
        return None
    out: dict[str, str] = {}
    for tok in f[1:]:
        k, _, v = tok.partition("=")
        if v in ("on", "off", "none", "unavailable"):
            out[k] = v
    return out


def _ephemeral_range() -> tuple[int, int]:
    try:
        lo, hi = Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split()
        return int(lo), int(hi)
    except Exception:  # noqa: BLE001
        return 32768, 60999


def listening_ports() -> list[dict]:
    """Sockets accepting connections: [{proto, addr, port, process, exposed}].

    TCP listeners, plus UDP sockets bound outside the ephemeral range (the
    rest are client sockets — a browser's QUIC connections, say — not
    services). Process names are only visible for your own processes.
    """
    if not shutil.which("ss"):
        return []
    r = _run(["ss", "-tulnpH"])
    if r is None or r.returncode != 0:
        return []
    import re
    lo, hi = _ephemeral_range()
    seen: set[tuple] = set()
    out: list[dict] = []
    for line in r.stdout.splitlines():
        f = line.split()
        if len(f) < 5:
            continue
        proto, state, local = f[0], f[1], f[4]
        if proto == "tcp" and state != "LISTEN":
            continue
        addr, _, port_s = local.rpartition(":")
        try:
            port = int(port_s)
        except ValueError:
            continue
        if proto == "udp" and (lo <= port <= hi or port in (68, 546)):
            continue  # client sockets: ephemeral ports, DHCP/DHCPv6 clients
        host, _, scope = addr.partition("%")  # "[fe80::1]%enp3s0", "127.0.0.53%lo"
        host = host.strip("[]")
        loopback = (host.startswith("127.") or host == "::1" or scope == "lo"
                    or host.startswith("::ffff:127."))
        m = re.search(r'\(\("([^"]+)"', line)
        proc = m.group(1) if m else ""
        key = (proto, port, host, proc)
        if key in seen:
            continue
        seen.add(key)
        out.append({"proto": proto, "addr": host or "*", "port": port,
                    "process": proc, "exposed": not loopback})
    out.sort(key=lambda d: (not d["exposed"], d["port"]))
    return out


def failed_units() -> list[str]:
    """Failed system and user units (user ones suffixed " (user)")."""
    out: list[str] = []
    for scope in ([], ["--user"]):
        r = _run(["systemctl", *scope, "--failed", "--plain", "--no-legend",
                  "--no-pager"])
        if r is None:
            continue
        for line in r.stdout.splitlines():
            f = line.split()
            if f:
                out.append(f[0] + (" (user)" if scope else ""))
    return out


def can_read_system_journal() -> bool:
    import grp
    try:
        names = {grp.getgrgid(g).gr_name for g in os.getgroups()}
    except Exception:  # noqa: BLE001
        return False
    return os.geteuid() == 0 or bool(names & {"wheel", "adm", "systemd-journal"})


# Messages logged at err+ on healthy systems. They say nothing is wrong, so
# counting them only teaches people to ignore the row. Matched on the text
# after "ident:", by substring.
_BENIGN_ERRORS = (
    # Intel TDX probe on CPUs/hosts without it (every AMD machine).
    "virt/tdx: TDX not supported by the host platform",
    # gnome-keyring PAM module at the display-manager greeter, before the
    # keyring daemon exists. Unlocking still happens at the real login.
    "gkr-pam: unable to locate daemon control file",
    # systemd-user tearing down a session logind already forgot.
    "Varlink call io.systemd.Login.ReleaseSession failed: "
    "io.systemd.Login.NoSuchSession",
    # sudo run without a terminal (scripts, `sudo -n`, build tools): it was
    # never asked for a password. A real wrong password logs
    # "incorrect password attempt", which is NOT in this list.
    ": a password is required ;",
    "pam_unix(sudo:auth): conversation failed",
    "pam_unix(sudo:auth): auth could not identify password for",
)

# "[   25.259859] host ident[pid]: message"
_JOURNAL_LINE = re.compile(r"^\[\s*[\d.]+\]\s+\S+\s+([^:\s]+):\s?(.*)$")


def boot_errors(limit: int = 300) -> tuple[int, list[str], int]:
    """(count, messages, hidden) for priority err+ in this boot's journal.

    Known-harmless messages and empty ones are left out of both the count and
    the list; `hidden` says how many were dropped so nothing is silently lost."""
    r = _run(["journalctl", "-b", "-p", "err", "-q", "--no-pager",
              "-o", "short-monotonic", "-n", str(limit)], timeout=8)
    if r is None or r.returncode != 0:
        return (0, [], 0)
    kept: list[str] = []
    hidden = 0
    for ln in r.stdout.splitlines():
        if not ln.strip():
            continue
        m = _JOURNAL_LINE.match(ln)
        msg = m.group(2) if m else ln
        if not msg.strip() or any(b in msg for b in _BENIGN_ERRORS):
            hidden += 1
            continue
        kept.append(ln)
    return (len(kept), kept, hidden)


def disk_health() -> list[dict]:
    """SMART state of every drive udisks knows: [{model, ok, temp_c, hours,
    detail}], read unprivileged over udisks (no smartctl/root needed)."""
    if not shutil.which("udisksctl"):
        return []
    r = _run(["udisksctl", "dump"], timeout=8)
    if r is None or r.returncode != 0:
        return []
    drives: dict[str, dict] = {}
    cur: dict | None = None
    iface = ""
    for line in r.stdout.splitlines():
        if line.startswith("/org/freedesktop/UDisks2/"):
            cur = drives.setdefault(line.rstrip(":"), {}) \
                if "/drives/" in line else None
            iface = ""
            continue
        if cur is None:
            continue
        s = line.strip()
        if s.startswith("org.freedesktop.UDisks2."):
            iface = s.rstrip(":")
            continue
        k, _, v = s.partition(":")
        v = v.strip()
        if iface.endswith(".Drive") and k == "Model":
            cur["model"] = v
        elif iface.endswith(".Drive") and k == "Size":
            cur["size"] = v
        elif iface.endswith((".Drive.Ata", ".NVMe.Controller")):
            cur[k] = v
            cur["kind"] = "nvme" if iface.endswith("NVMe.Controller") else "ata"
    out: list[dict] = []
    for d in drives.values():
        if "kind" not in d:
            continue  # no SMART interface (USB stick, SD card…)
        model = d.get("model") or tr("Unknown drive")
        temp = None
        try:
            k = float(d.get("SmartTemperature", "0") or 0)
            temp = round(k - 273.15) if k > 0 else None
        except ValueError:
            pass
        hours = None
        try:
            if d["kind"] == "nvme":
                hours = int(d.get("SmartPowerOnHours", "") or 0) or None
            else:
                hours = int(int(d.get("SmartPowerOnSeconds", "") or 0) / 3600) or None
        except ValueError:
            pass
        if d["kind"] == "nvme":
            warn = d.get("SmartCriticalWarning", "").strip("[] ")
            if not d.get("SmartUpdated") or d.get("SmartUpdated") == "0":
                ok, detail = None, tr("SMART not available")
            else:
                ok = not warn
                detail = tr("Critical warning: {w}").format(w=warn) if warn else ""
        else:
            if d.get("SmartSupported") != "true" or d.get("SmartEnabled") != "true":
                ok, detail = None, tr("SMART not enabled")
            else:
                ok = d.get("SmartFailing") != "true"
                detail = "" if ok else tr("Drive reports it is failing")
        out.append({"model": model, "ok": ok, "temp_c": temp, "hours": hours,
                    "detail": detail})
    out.sort(key=lambda d: d["model"])
    return out


def battery_health() -> list[dict]:
    """[{name, capacity, health, cycles, status}] for each battery."""
    out: list[dict] = []
    for bat in sorted(glob.glob("/sys/class/power_supply/BAT*")):
        def rd(name: str, bat: str = bat) -> str:
            try:
                return Path(bat, name).read_text().strip()
            except Exception:  # noqa: BLE001
                return ""
        full = rd("energy_full") or rd("charge_full")
        design = rd("energy_full_design") or rd("charge_full_design")
        health = None
        try:
            if full and design and int(design) > 0:
                health = round(100 * int(full) / int(design))
        except ValueError:
            pass
        cycles = rd("cycle_count")
        out.append({"name": os.path.basename(bat),
                    "capacity": int(rd("capacity")) if rd("capacity").isdigit() else None,
                    "health": health,
                    "cycles": int(cycles) if cycles.isdigit() and int(cycles) > 0 else None,
                    "status": rd("status")})
    return out


def last_system_upgrade() -> float | None:
    """Unix time of the last `pacman -Syu`, from the tail of pacman.log."""
    import datetime
    try:
        with open("/var/log/pacman.log", "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 4_000_000))
            data = f.read().decode(errors="ignore")
    except Exception:  # noqa: BLE001
        return None
    stamp = None
    for line in data.splitlines():
        if "starting full system upgrade" in line and line.startswith("["):
            stamp = line[1:line.index("]")]
    if not stamp:
        return None
    try:
        return datetime.datetime.fromisoformat(stamp).timestamp()
    except ValueError:
        try:
            return datetime.datetime.strptime(stamp, "%Y-%m-%d %H:%M").timestamp()
        except ValueError:
            return None


def pending_updates(timeout: float = 90.0) -> tuple[int, list[str]] | None:
    """(count, ["pkg old -> new", ...]) via checkupdates, or None if the tool is
    missing or failed. Contacts the configured mirrors — run on request only."""
    if not shutil.which("checkupdates"):
        return None
    r = _run(["checkupdates"], timeout=timeout)
    if r is None:
        return None
    # checkupdates: 0 = updates listed, 2 = none, 1 = error.
    if r.returncode == 2:
        return (0, [])
    if r.returncode != 0:
        return None
    lines = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
    return (len(lines), lines)


def _dm_crypt(name: str, depth: int = 0) -> bool:
    """Whether block device `name` (dm-0, nvme0n1p2…) is, or sits on, dm-crypt."""
    base = Path("/sys/class/block", name)
    try:
        if (base / "dm" / "uuid").read_text().startswith("CRYPT-"):
            return True
    except OSError:
        pass
    if depth > 4:
        return False
    try:
        slaves = os.listdir(base / "slaves")
    except OSError:
        return False
    return any(_dm_crypt(s, depth + 1) for s in slaves)


def root_encrypted() -> bool | None:
    """Whether / lives on an encrypted device (LUKS, also under LVM)."""
    r = _run(["findmnt", "-n", "-o", "SOURCE", "/"])
    if r is None or r.returncode != 0 or not r.stdout.strip():
        return None
    src = r.stdout.strip().split("[", 1)[0]
    if not src.startswith("/dev/"):
        return None
    return _dm_crypt(os.path.basename(os.path.realpath(src)))


def uptime_seconds() -> float | None:
    try:
        return float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        return None


def snapshot_info() -> dict:
    """{"installed", "snap_pac", "configured", "last_activity"} for snapper.

    The snapshot list itself is root-only (/.snapshots is 0750 root), so the
    unprivileged view is the directory's mtime: it changes whenever a snapshot
    is created or cleaned up.
    """
    vers = package_versions(["snapper", "snap-pac"])
    info = {"installed": "snapper" in vers, "snap_pac": "snap-pac" in vers,
            "configured": Path("/etc/snapper/configs/root").exists(),
            "last_activity": None}
    try:
        info["last_activity"] = os.stat("/.snapshots").st_mtime
    except Exception:  # noqa: BLE001
        pass
    return info
