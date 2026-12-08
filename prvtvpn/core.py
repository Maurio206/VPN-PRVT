"""Gemeinsame Abläufe für Oberfläche (GUI) und Kommandozeile (CLI)."""

from __future__ import annotations

import datetime as _dt
import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from . import leaktest, remote, wgconfig, winwg
from .store import TunnelMeta, TunnelStore

DEFAULT_TUNNEL = "PrvtVPN"

Log = Callable[[str], None]


class PrvtVpnError(RuntimeError):
    pass


def _now() -> str:
    return _dt.datetime.now().isoformat(timespec="seconds")


def require_wireguard() -> None:
    if not winwg.is_installed():
        raise PrvtVpnError(
            "WireGuard für Windows ist nicht installiert.\n"
            "Installation (offizielle Quelle): https://www.wireguard.com/install/\n"
            "oder in PowerShell:  winget install --id WireGuard.WireGuard -e")


def require_admin() -> None:
    if not winwg.is_admin():
        raise PrvtVpnError("Für diese Aktion sind Administratorrechte nötig.")


# --------------------------------------------------------------------------- Einrichtung

def setup_server(target: remote.ServerTarget, *, tunnel: str = DEFAULT_TUNNEL,
                 device: str | None = None, mtu: int | None = None,
                 store: TunnelStore | None = None, log: Log = print,
                 batch: bool = False,
                 keygen: Callable[[], tuple[str, str]] | None = None) -> Path:
    """Richtet den Server ein und speichert die fertige Tunnel-Konfiguration."""
    if not wgconfig.is_valid_tunnel_name(tunnel):
        raise PrvtVpnError("Tunnelname: nur Buchstaben, Ziffern und _ = + . - (max. 32 Zeichen).")
    target.validate()
    device = remote.sanitize_device_name(device or remote.default_device_name())
    store = store or TunnelStore()

    if keygen is None:
        require_wireguard()

        def keygen() -> tuple[str, str]:
            priv = winwg.genkey()
            return priv, winwg.pubkey(priv)

    log("Erzeuge Schlüsselpaar lokal (der private Schlüssel verlässt diesen PC nie) ...")
    priv, pub = keygen()

    res = remote.provision(target, device, pub, log=log, batch=batch)
    log(f"Server eingerichtet (Prvt-VPN {res.version or '?'}). Gerät '{device}' hat {res.address4}.")

    dns = [res.dns4] + ([res.dns6] if res.dns6 else [])
    conf = wgconfig.build_client_config(
        private_key=priv, address4=res.address4, address6=res.address6, dns=dns,
        server_public_key=res.server_public_key, preshared_key=res.preshared_key,
        endpoint_host=target.host, endpoint_port=res.listen_port, mtu=mtu,
    )
    meta = TunnelMeta(name=tunnel, server_host=target.host, server_port=res.listen_port,
                      ssh_user=target.ssh_user, ssh_port=int(target.ssh_port),
                      ssh_key=str(target.ssh_key or ""), device_name=device, source="setup", created=_now())
    path = store.save(meta, conf)
    log(f"Konfiguration geschützt gespeichert: {path}")
    return path


@dataclass
class ImportPreview:
    tunnel: str
    findings: list[wgconfig.Finding]
    conf_text: str
    server_host: str | None


def preview_import(file_path: Path, tunnel: str | None = None) -> ImportPreview:
    p = Path(file_path)
    try:
        text = p.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError:
        raise PrvtVpnError("Datei ist keine Textdatei (UTF-8).") from None
    try:
        cfg = wgconfig.parse(text)
    except wgconfig.ConfigError as e:
        raise PrvtVpnError(f"Ungültige WireGuard-Konfiguration: {e}") from None
    findings = wgconfig.audit(cfg)
    cfg = wgconfig.sanitize(cfg)
    name = tunnel or remote.sanitize_device_name(p.stem)
    if not wgconfig.is_valid_tunnel_name(name):
        name = DEFAULT_TUNNEL
    return ImportPreview(tunnel=name, findings=findings, conf_text=cfg.render(),
                         server_host=wgconfig.endpoint_ip(cfg))


def commit_import(pv: ImportPreview, store: TunnelStore | None = None) -> Path:
    if wgconfig.has_errors(pv.findings):
        raise PrvtVpnError("Die Konfiguration enthält Fehler und wird nicht übernommen.")
    store = store or TunnelStore()
    meta = TunnelMeta(name=pv.tunnel, server_host=pv.server_host or "", source="import",
                      created=_now(), notes=[str(f) for f in pv.findings])
    return store.save(meta, pv.conf_text)


# --------------------------------------------------------------------------- Verbinden

def connect(tunnel: str, store: TunnelStore | None = None, log: Log = print) -> None:
    require_wireguard()
    require_admin()
    store = store or TunnelStore()
    if not store.exists(tunnel):
        raise PrvtVpnError(f"Tunnel '{tunnel}' gibt es nicht.")
    cfg = wgconfig.parse(store.read_conf(tunnel))
    if wgconfig.has_errors(wgconfig.audit(cfg)):
        raise PrvtVpnError("Gespeicherte Konfiguration ist fehlerhaft – bitte neu einrichten/importieren.")
    # Zwei Voll-Tunnel gleichzeitig vertragen sich nicht.
    ours = set(store.list())
    for other in winwg.active_tunnels():
        if other == tunnel:
            log(f"'{tunnel}' ist bereits verbunden.")
            return
        if other in ours:
            log(f"Trenne zuerst '{other}' ...")
            winwg.uninstall_tunnel(other)
        else:
            raise PrvtVpnError(f"Ein anderer WireGuard-Tunnel ('{other}') ist aktiv. Bitte zuerst dort trennen.")
    log(f"Verbinde '{tunnel}' ...")
    winwg.install_tunnel(store.conf_path(tunnel))
    log("Verbunden. Kill-Switch aktiv – startet automatisch mit Windows.")


def disconnect(tunnel: str, log: Log = print) -> None:
    require_wireguard()
    require_admin()
    winwg.uninstall_tunnel(tunnel)
    log(f"'{tunnel}' getrennt. ACHTUNG: Dein Verkehr ist jetzt NICHT mehr geschützt.")


def remove(tunnel: str, store: TunnelStore | None = None, log: Log = print) -> None:
    require_admin()
    store = store or TunnelStore()
    if winwg.is_installed() and winwg.service_state(tunnel) != "NONE":
        winwg.uninstall_tunnel(tunnel)
    store.delete(tunnel)
    log(f"Tunnel '{tunnel}' gelöscht (lokal). Auf dem Server bleibt das Gerät eingetragen, "
        "bis du es dort entfernst: prvt-vpn remove-peer <gerät>")


@dataclass
class Status:
    tunnel: str
    state: str                       # RUNNING / STOPPED / NONE / ...
    stats: winwg.TunnelStats | None
    meta: TunnelMeta | None

    @property
    def connected(self) -> bool:
        return self.state == "RUNNING"

    @property
    def healthy(self) -> bool:
        """Verbunden und Handshake jünger als 3 Minuten."""
        age = self.stats.handshake_age if self.stats else None
        return self.connected and age is not None and age < 180


def status(tunnel: str, store: TunnelStore | None = None) -> Status:
    store = store or TunnelStore()
    meta = store.read_meta(tunnel) if store.exists(tunnel) else None
    if not winwg.is_installed():
        return Status(tunnel, "NONE", None, meta)
    st = winwg.service_state(tunnel)
    stats = winwg.stats(tunnel) if st == "RUNNING" else None
    return Status(tunnel, st, stats, meta)


def run_leaktest(tunnel: str, store: TunnelStore | None = None) -> list[leaktest.CheckResult]:
    store = store or TunnelStore()
    conf = store.read_conf(tunnel) if store.exists(tunnel) else None
    host = None
    if conf:
        try:
            host = wgconfig.endpoint_ip(wgconfig.parse(conf))
        except wgconfig.ConfigError:
            host = None
    return leaktest.run(conf, host)


def target_from_meta(meta: TunnelMeta) -> remote.ServerTarget:
    if not meta.server_host or not meta.ssh_user:
        raise PrvtVpnError("Für diesen Tunnel sind keine Server-Zugangsdaten gespeichert (importiert?).")
    key = Path(meta.ssh_key) if meta.ssh_key and Path(meta.ssh_key).is_file() else None
    return remote.ServerTarget(host=meta.server_host, ssh_user=meta.ssh_user, ssh_port=meta.ssh_port or 22,
                               ssh_key=key)


def resolve_ok(host: str) -> bool:
    try:
        socket.getaddrinfo(host, None)
        return True
    except OSError:
        return False
