"""Anbindung an das offizielle "WireGuard für Windows".

Die eigentliche Verschlüsselung macht WireGuard (geprüfter, quelloffener Code).
Dieses Modul steuert es nur:

* Schlüssel erzeugen (``wg.exe genkey`` / ``pubkey`` / ``genpsk``)
* Tunnel als Windows-Dienst installieren -> startet automatisch mit Windows,
  Kill-Switch aktiv, solange der Dienst läuft
* Status abfragen, Tunnel entfernen
"""

from __future__ import annotations

import ctypes
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from .wgconfig import is_valid_key, is_valid_tunnel_name

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


class WireGuardError(RuntimeError):
    pass


def _program_files() -> Path:
    return Path(os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles") or r"C:\Program Files")


def wireguard_dir() -> Path:
    return _program_files() / "WireGuard"


def find_wireguard_exe() -> Path | None:
    p = wireguard_dir() / "wireguard.exe"
    if p.is_file():
        return p
    w = shutil.which("wireguard.exe")
    return Path(w) if w else None


def find_wg_exe() -> Path | None:
    p = wireguard_dir() / "wg.exe"
    if p.is_file():
        return p
    w = shutil.which("wg.exe") or shutil.which("wg")
    return Path(w) if w else None


def is_installed() -> bool:
    return find_wireguard_exe() is not None and find_wg_exe() is not None


def _run(args: list[str], *, input_text: str | None = None, timeout: int = 60,
         check: bool = True) -> subprocess.CompletedProcess:
    try:
        cp = subprocess.run(
            args, input=input_text, capture_output=True, text=True,
            timeout=timeout, creationflags=CREATE_NO_WINDOW,
            encoding="utf-8", errors="replace",
        )
    except FileNotFoundError as e:
        raise WireGuardError(f"Programm nicht gefunden: {args[0]}") from e
    except subprocess.TimeoutExpired as e:
        raise WireGuardError(f"Zeitüberschreitung bei: {Path(args[0]).name}") from e
    if check and cp.returncode != 0:
        msg = (cp.stderr or cp.stdout or "").strip()
        raise WireGuardError(f"{Path(args[0]).name} fehlgeschlagen ({cp.returncode}): {msg}")
    return cp


def _wg() -> str:
    wg = find_wg_exe()
    if not wg:
        raise WireGuardError("WireGuard ist nicht installiert (wg.exe fehlt).")
    return str(wg)


# --------------------------------------------------------------------------- Schlüssel

def genkey() -> str:
    key = _run([_wg(), "genkey"]).stdout.strip()
    if not is_valid_key(key):
        raise WireGuardError("wg genkey lieferte keinen gültigen Schlüssel.")
    return key


def pubkey(private_key: str) -> str:
    if not is_valid_key(private_key):
        raise WireGuardError("Ungültiger privater Schlüssel.")
    key = _run([_wg(), "pubkey"], input_text=private_key + "\n").stdout.strip()
    if not is_valid_key(key):
        raise WireGuardError("wg pubkey lieferte keinen gültigen Schlüssel.")
    return key


# --------------------------------------------------------------------------- Rechte

def is_admin() -> bool:
    if os.name != "nt":
        return os.geteuid() == 0  # type: ignore[attr-defined]
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin(args: list[str]) -> bool:
    """Startet dieses Programm mit Administratorrechten neu (UAC-Abfrage)."""
    exe = Path(sys.executable)
    pyw = exe.with_name("pythonw.exe")
    if pyw.is_file():
        exe = pyw
    root = Path(__file__).resolve().parent.parent
    entry = root / "Prvt-VPN.pyw"
    params = subprocess.list2cmdline([str(entry), *args])
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", str(exe), params, str(root), 1)
    return rc > 32


# --------------------------------------------------------------------------- Tunnel-Dienst

def service_name(tunnel: str) -> str:
    return f"WireGuardTunnel${tunnel}"


def service_state(tunnel: str) -> str:
    """'RUNNING', 'START_PENDING', 'STOP_PENDING', 'STOPPED' oder 'NONE' (kein Dienst)."""
    if not is_valid_tunnel_name(tunnel):
        raise WireGuardError("Ungültiger Tunnelname.")
    cp = _run(["sc.exe", "query", service_name(tunnel)], check=False, timeout=15)
    m = re.search(r"STATE\s*:\s*\d+\s+(\w+)", cp.stdout or "")
    if cp.returncode != 0 or not m:
        return "NONE"
    return m.group(1).upper()


def install_tunnel(conf_path: Path, wait_seconds: float = 20.0) -> None:
    """Installiert & startet den Tunnel als Dienst (Autostart mit Windows)."""
    exe = find_wireguard_exe()
    if not exe:
        raise WireGuardError("WireGuard ist nicht installiert.")
    conf_path = Path(conf_path)
    if conf_path.suffix != ".conf" or not is_valid_tunnel_name(conf_path.stem):
        raise WireGuardError("Ungültiger Konfigurationspfad.")
    _run([str(exe), "/installtunnelservice", str(conf_path)], timeout=60)
    start = time.monotonic()
    while time.monotonic() - start < wait_seconds:
        st = service_state(conf_path.stem)
        if st == "RUNNING":
            return
        # Dienst ist nach einigen Sekunden immer noch/wieder gestoppt -> Fehler
        if st in ("STOPPED", "NONE") and time.monotonic() - start > 5:
            break
        time.sleep(0.5)
    raise WireGuardError(
        "Der Tunnel-Dienst ist nicht gestartet. Mögliche Ursachen: Konfigurationsfehler oder "
        "ein anderer VPN-Client blockiert. Details in der WireGuard-App unter 'Protokoll'.")


def uninstall_tunnel(tunnel: str, wait_seconds: float = 15.0) -> None:
    exe = find_wireguard_exe()
    if not exe:
        raise WireGuardError("WireGuard ist nicht installiert.")
    if not is_valid_tunnel_name(tunnel):
        raise WireGuardError("Ungültiger Tunnelname.")
    if service_state(tunnel) == "NONE":
        return
    _run([str(exe), "/uninstalltunnelservice", tunnel], timeout=60)
    deadline = time.monotonic() + wait_seconds
    while time.monotonic() < deadline:
        if service_state(tunnel) == "NONE":
            return
        time.sleep(0.5)


def active_tunnels() -> list[str]:
    """Alle laufenden WireGuard-Tunnel-Dienste (auch fremde)."""
    cp = _run(["sc.exe", "query", "type=", "service", "state=", "all"], check=False, timeout=20)
    names = re.findall(r"SERVICE_NAME:\s*WireGuardTunnel\$(\S+)", cp.stdout or "")
    return [n for n in names if service_state(n) == "RUNNING"]


@dataclass
class TunnelStats:
    latest_handshake: int = 0       # Unix-Zeit, 0 = noch nie
    rx_bytes: int = 0
    tx_bytes: int = 0
    endpoint: str = ""

    @property
    def handshake_age(self) -> float | None:
        return None if not self.latest_handshake else max(0.0, time.time() - self.latest_handshake)


def stats(tunnel: str) -> TunnelStats | None:
    """Liest Handshake/Datenmenge über ``wg show <tunnel> dump`` (benötigt Admin)."""
    if not is_valid_tunnel_name(tunnel):
        return None
    wg = find_wg_exe()
    if not wg:
        return None
    cp = _run([str(wg), "show", tunnel, "dump"], check=False, timeout=10)
    if cp.returncode != 0:
        return None
    lines = [ln for ln in (cp.stdout or "").splitlines() if ln.strip()]
    if len(lines) < 2:
        return TunnelStats()
    # Peer-Zeile: pubkey psk endpoint allowed-ips latest-handshake rx tx keepalive
    parts = lines[1].split("\t")
    if len(parts) < 7:
        return TunnelStats()
    try:
        return TunnelStats(latest_handshake=int(parts[4]), rx_bytes=int(parts[5]),
                           tx_bytes=int(parts[6]), endpoint=parts[2] if parts[2] != "(none)" else "")
    except ValueError:
        return TunnelStats()


def format_bytes(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"
