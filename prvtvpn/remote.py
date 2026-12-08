"""Server über SSH einrichten.

Ablauf (der private Schlüssel verlässt NIE diesen Computer):

1. Lokal wird ein Schlüsselpaar erzeugt (wg.exe).
2. Per SSH wird das Server-Skript übertragen, nach /usr/local/sbin/prvt-vpn
   installiert und ``prvt-vpn provision <gerät> --pubkey <öffentlicher schlüssel>``
   ausgeführt.
3. Der Server antwortet mit seinem öffentlichen Schlüssel, Pre-Shared-Key,
   Tunnel-Adressen und DNS. Jeder Wert wird streng geprüft.

SSH selbst ist verschlüsselt und authentifiziert den Server über seinen
Host-Key (beim ersten Kontakt gespeichert, danach bei jeder Verbindung geprüft).
"""

from __future__ import annotations

import base64
import ipaddress
import os
import re
import shlex
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .wgconfig import is_valid_host, is_valid_key

CREATE_NEW_CONSOLE = 0x00000010 if os.name == "nt" else 0
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

SERVER_SCRIPT = Path(__file__).resolve().parent.parent / "server" / "prvt-vpn-server.sh"
REMOTE_BIN = "/usr/local/sbin/prvt-vpn"

_USER_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
_DEVICE_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


class RemoteError(RuntimeError):
    pass


@dataclass
class ServerTarget:
    host: str
    ssh_user: str = "root"
    ssh_port: int = 22
    ssh_key: Path | None = None
    vpn_port: int = 51820
    dns_mode: str = "recursive"          # "recursive" oder "quad9"

    def validate(self) -> None:
        if not is_valid_host(self.host):
            raise RemoteError("Ungültige Server-Adresse (IP oder Hostname ohne http:// und ohne Port).")
        if not _USER_RE.match(self.ssh_user):
            raise RemoteError("Ungültiger SSH-Benutzername.")
        if not 1 <= int(self.ssh_port) <= 65535:
            raise RemoteError("Ungültiger SSH-Port.")
        if not 1 <= int(self.vpn_port) <= 65535:
            raise RemoteError("Ungültiger VPN-Port.")
        if self.dns_mode not in ("recursive", "quad9"):
            raise RemoteError("Ungültiger DNS-Modus.")
        if self.ssh_key is not None and not Path(self.ssh_key).is_file():
            raise RemoteError(f"SSH-Schlüsseldatei nicht gefunden: {self.ssh_key}")


@dataclass
class ProvisionResult:
    server_public_key: str
    listen_port: int
    preshared_key: str
    address4: str
    address6: str | None
    dns4: str
    dns6: str | None
    version: str = ""


def sanitize_device_name(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "-", name or "").strip("-")[:32]
    return cleaned or "laptop"


def default_device_name() -> str:
    return sanitize_device_name(os.environ.get("COMPUTERNAME", "") or "laptop").lower()


def ssh_exe() -> str:
    win = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "OpenSSH" / "ssh.exe"
    return str(win) if win.is_file() else "ssh"


def ssh_base_args(t: ServerTarget, *, batch: bool, tty: bool = False) -> list[str]:
    args = [
        ssh_exe(),
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=20",
        "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=8",
        "-p", str(int(t.ssh_port)),
    ]
    if batch:
        args += ["-o", "BatchMode=yes"]
    if t.ssh_key:
        args += ["-i", str(t.ssh_key), "-o", "IdentitiesOnly=yes"]
    if tty:
        args.append("-t")
    args.append(f"{t.ssh_user}@{t.host}")
    return args


def _remote_provision_command(device: str, pubkey: str, t: ServerTarget) -> str:
    """POSIX-sh-Befehl: Skript von stdin installieren und 'provision' ausführen."""
    run_args = " ".join(shlex.quote(a) for a in [
        REMOTE_BIN, "provision", device, "--pubkey", pubkey,
        "--port", str(int(t.vpn_port)), "--dns", t.dns_mode,
    ])
    return (
        "set -e; umask 077; t=$(mktemp); trap 'rm -f \"$t\"' EXIT; cat > \"$t\"; "
        "if [ \"$(id -u)\" -eq 0 ]; then S=; else S='sudo -n'; fi; "
        f"$S install -m 0755 \"$t\" {REMOTE_BIN}; "
        f"$S {run_args}"
    )


def parse_result(stdout: str) -> ProvisionResult:
    """Wertet den Block zwischen PRVTVPN-BEGIN und PRVTVPN-END aus."""
    lines = [ln.strip() for ln in stdout.splitlines()]
    try:
        start = lines.index("PRVTVPN-BEGIN")
        end = lines.index("PRVTVPN-END", start)
    except ValueError:
        raise RemoteError("Der Server hat kein Ergebnis geliefert (siehe Protokoll).") from None
    data: dict[str, str] = {}
    for ln in lines[start + 1:end]:
        if "=" in ln:
            k, v = ln.split("=", 1)
            data[k.strip()] = v.strip()

    def need(key: str) -> str:
        if key not in data or not data[key]:
            raise RemoteError(f"Antwort des Servers unvollständig: '{key}' fehlt.")
        return data[key]

    spk = need("server_public_key")
    psk = need("preshared_key")
    if not is_valid_key(spk) or not is_valid_key(psk):
        raise RemoteError("Server lieferte ungültige Schlüssel.")
    try:
        port = int(need("listen_port"))
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        raise RemoteError("Server lieferte einen ungültigen Port.") from None
    try:
        a4 = ipaddress.ip_interface(need("address4"))
        d4 = ipaddress.ip_address(need("dns4"))
        a6 = ipaddress.ip_interface(data["address6"]) if data.get("address6") else None
        d6 = ipaddress.ip_address(data["dns6"]) if data.get("dns6") else None
    except ValueError:
        raise RemoteError("Server lieferte ungültige Adressen.") from None
    if a4.version != 4 or d4.version != 4 or not a4.ip.is_private:
        raise RemoteError("Server lieferte unerwartete IPv4-Adressen.")
    if (a6 is not None and a6.version != 6) or (d6 is not None and d6.version != 6):
        raise RemoteError("Server lieferte unerwartete IPv6-Adressen.")
    return ProvisionResult(
        server_public_key=spk, listen_port=port, preshared_key=psk,
        address4=str(a4), address6=str(a6) if a6 else None,
        dns4=str(d4), dns6=str(d6) if d6 else None,
        version=data.get("version", ""),
    )


def _explain_ssh_failure(stderr: str, rc: int) -> str:
    s = stderr.lower()
    if "remote host identification has changed" in s or "host key verification failed" in s:
        return ("Der Server-Schlüssel (Host-Key) hat sich geändert! Das passiert nach einer Neuinstallation "
                "des Servers – oder bei einem Angriff. Wenn du den Server neu installiert hast, entferne den "
                "alten Eintrag mit:  ssh-keygen -R <Server-Adresse>")
    if "permission denied" in s:
        return "Anmeldung abgelehnt: Benutzername, Passwort oder SSH-Schlüssel stimmen nicht."
    if "sudo: a password is required" in s or "sudo: a terminal is required" in s:
        return ("Der Benutzer braucht für sudo ein Passwort. Bitte als 'root' verbinden oder sudo ohne Passwort "
                "erlauben (siehe Anleitung, manuelle Einrichtung).")
    if "connection timed out" in s or "operation timed out" in s:
        return "Server nicht erreichbar (Zeitüberschreitung). Adresse und SSH-Port prüfen."
    if "connection refused" in s:
        return "Verbindung abgelehnt: Auf diesem Port läuft kein SSH-Dienst."
    if "could not resolve hostname" in s:
        return "Server-Adresse konnte nicht aufgelöst werden (Tippfehler?)."
    return f"Einrichtung fehlgeschlagen (Code {rc}). Details siehe Protokoll."


def provision(t: ServerTarget, device: str, client_pubkey: str, *,
              log: Callable[[str], None] = print, batch: bool = False,
              timeout: int = 1800) -> ProvisionResult:
    """Richtet den Server ein und registriert dieses Gerät.

    batch=False: Für die Passworteingabe öffnet sich ein Konsolenfenster.
    batch=True:  Nur Schlüssel-Anmeldung, keine Rückfragen (für Tests/Automatisierung).
    """
    t.validate()
    if not _DEVICE_RE.match(device):
        raise RemoteError("Ungültiger Gerätename.")
    if not is_valid_key(client_pubkey):
        raise RemoteError("Ungültiger öffentlicher Schlüssel.")
    script = SERVER_SCRIPT.read_bytes().replace(b"\r\n", b"\n")

    args = ssh_base_args(t, batch=batch) + [_remote_provision_command(device, client_pubkey, t)]
    flags = CREATE_NO_WINDOW if batch else CREATE_NEW_CONSOLE
    log(f"Verbinde per SSH mit {t.ssh_user}@{t.host}:{t.ssh_port} ...")
    if not batch:
        log("Falls nach einem Passwort gefragt wird: im geöffneten Konsolenfenster eingeben.")
    proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, creationflags=flags)
    err_lines: list[str] = []

    def pump_stderr() -> None:
        assert proc.stderr is not None
        for raw in iter(proc.stderr.readline, b""):
            line = raw.decode("utf-8", "replace").rstrip()
            line = re.sub(r"\x1b\[[0-9;]*m", "", line)
            err_lines.append(line)
            if line:
                log(line)

    th = threading.Thread(target=pump_stderr, daemon=True)
    th.start()
    try:
        assert proc.stdin is not None and proc.stdout is not None
        try:
            proc.stdin.write(script)
            proc.stdin.close()
        except (BrokenPipeError, OSError):
            pass  # Verbindung schon beendet – Fehler kommt über stderr/Exitcode
        out = proc.stdout.read()
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise RemoteError("Zeitüberschreitung bei der Server-Einrichtung.") from None
    finally:
        th.join(timeout=5)
    if proc.returncode != 0:
        raise RemoteError(_explain_ssh_failure("\n".join(err_lines), proc.returncode))
    return parse_result(out.decode("utf-8", "replace"))


def open_server_console(t: ServerTarget, remote_args: list[str]) -> None:
    """Öffnet ein sichtbares Konsolenfenster mit einem prvt-vpn-Befehl auf dem Server
    (z. B. 'add-peer handy --generate' -> zeigt QR-Code für die Handy-App)."""
    t.validate()
    for a in remote_args:
        if not re.match(r"^[A-Za-z0-9_.:-]{1,64}$", a):
            raise RemoteError(f"Ungültiges Argument: {a!r}")
    cmd = " ".join([REMOTE_BIN, *remote_args])     # Argumente sind oben auf [A-Za-z0-9_.:-] geprüft
    # Bewusst ohne doppelte Anführungszeichen (Windows PowerShell 5.1 gibt sie fehlerhaft weiter).
    remote = f"if [ $(id -u) -eq 0 ]; then {cmd}; else sudo {cmd}; fi"
    args = ssh_base_args(t, batch=False, tty=True) + [remote]
    ps_args = ", ".join("'" + a.replace("'", "''") + "'" for a in args[1:])
    exe = args[0].replace("'", "''")
    ps = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
        f"$a = @({ps_args})\n"
        f"& '{exe}' @a\n"
        "Write-Host ''\n"
        "Read-Host 'Fertig. Enter druecken zum Schliessen'\n"
    )
    encoded = base64.b64encode(ps.encode("utf-16-le")).decode("ascii")
    # Eigenes Fenster, das offen bleibt, damit man z. B. den QR-Code scannen kann.
    subprocess.Popen(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
                      "-EncodedCommand", encoded], creationflags=CREATE_NEW_CONSOLE)
