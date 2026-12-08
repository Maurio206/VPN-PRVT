"""Einstiegspunkt:  python -m prvtvpn [befehl]

Ohne Befehl startet die grafische Oberfläche.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, core, remote, wgconfig, winwg
from .store import StoreError, TunnelStore


def _print_findings(findings: list[wgconfig.Finding]) -> None:
    if not findings:
        print("  Keine Auffälligkeiten.")
    for f in findings:
        print(f"  {f}")


def cmd_setup(a: argparse.Namespace) -> int:
    t = remote.ServerTarget(host=a.host, ssh_user=a.user, ssh_port=a.ssh_port,
                            ssh_key=Path(a.key) if a.key else None,
                            vpn_port=a.vpn_port, dns_mode=a.dns)
    core.setup_server(t, tunnel=a.tunnel, device=a.device, mtu=a.mtu, batch=a.batch)
    if a.connect:
        core.connect(a.tunnel)
    else:
        print(f"Fertig. Verbinden mit:  python -m prvtvpn connect {a.tunnel}")
    return 0


def cmd_import(a: argparse.Namespace) -> int:
    pv = core.preview_import(Path(a.file), a.tunnel)
    print(f"Prüfung von {a.file}:")
    _print_findings(pv.findings)
    if wgconfig.has_errors(pv.findings):
        print("Import abgebrochen: Fehler in der Konfiguration.")
        return 2
    if not a.yes:
        if input(f"Als Tunnel '{pv.tunnel}' übernehmen? [j/N] ").strip().lower() not in ("j", "ja", "y", "yes"):
            print("Abgebrochen.")
            return 1
    path = core.commit_import(pv)
    print(f"Gespeichert: {path}")
    return 0


def cmd_check(a: argparse.Namespace) -> int:
    text = Path(a.file).read_text(encoding="utf-8-sig")
    try:
        findings = wgconfig.audit(wgconfig.parse(text))
    except wgconfig.ConfigError as e:
        print(f"Ungültig: {e}")
        return 2
    _print_findings(findings)
    return 2 if wgconfig.has_errors(findings) else 0


def cmd_connect(a: argparse.Namespace) -> int:
    core.connect(a.tunnel)
    return 0


def cmd_disconnect(a: argparse.Namespace) -> int:
    core.disconnect(a.tunnel)
    return 0


def cmd_status(a: argparse.Namespace) -> int:
    st = core.status(a.tunnel)
    print(f"Tunnel:   {st.tunnel}")
    print(f"Zustand:  {'VERBUNDEN' if st.connected else 'getrennt'} ({st.state})")
    if st.meta and st.meta.server_host:
        print(f"Server:   {st.meta.server_host}:{st.meta.server_port or ''}")
    if st.stats:
        age = st.stats.handshake_age
        print(f"Handshake vor: {'nie' if age is None else f'{age:.0f} s'}")
        print(f"Empfangen: {winwg.format_bytes(st.stats.rx_bytes)}   Gesendet: {winwg.format_bytes(st.stats.tx_bytes)}")
    elif st.connected and not winwg.is_admin():
        print("(Details nur mit Administratorrechten sichtbar)")
    return 0 if st.connected else 3


def cmd_list(_a: argparse.Namespace) -> int:
    names = TunnelStore().list()
    if not names:
        print("Noch keine Tunnel. Einrichten mit:  python -m prvtvpn setup --host <server>")
    for n in names:
        st = winwg.service_state(n) if winwg.is_installed() else "NONE"
        print(f"  {n:<20} {'VERBUNDEN' if st == 'RUNNING' else 'getrennt'}")
    return 0


def cmd_leaktest(a: argparse.Namespace) -> int:
    from . import leaktest
    results = core.run_leaktest(a.tunnel)
    for r in results:
        print(r)
    print("=>", leaktest.summary(results))
    return 0 if not any(r.status == "fehler" for r in results) else 2


def cmd_remove(a: argparse.Namespace) -> int:
    if not a.yes and input(f"Tunnel '{a.tunnel}' wirklich löschen? [j/N] ").strip().lower() not in ("j", "ja"):
        return 1
    core.remove(a.tunnel)
    return 0


def cmd_add_device(a: argparse.Namespace) -> int:
    meta = TunnelStore().read_meta(a.tunnel)
    name = remote.sanitize_device_name(a.name)
    remote.open_server_console(core.target_from_meta(meta), ["add-peer", name, "--generate",
                                                              "--endpoint", meta.server_host])
    print("Konsolenfenster geöffnet – dort den QR-Code mit der WireGuard-App scannen.")
    return 0


def cmd_server(a: argparse.Namespace) -> int:
    meta = TunnelStore().read_meta(a.tunnel)
    remote.open_server_console(core.target_from_meta(meta), a.args or ["status"])
    return 0


def cmd_gui(_a: argparse.Namespace) -> int:
    if not winwg.is_admin():
        if winwg.relaunch_as_admin(["gui"]):
            return 0
        print("Administratorrechte wurden nicht erteilt – die Oberfläche startet eingeschränkt.")
    from .gui import main as gui_main
    gui_main()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="prvtvpn", description="Prvt-VPN – dein eigenes, privates VPN (WireGuard).")
    p.add_argument("--version", action="version", version=f"Prvt-VPN {__version__}")
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("gui", help="Grafische Oberfläche starten (Standard)")
    s.set_defaults(func=cmd_gui)

    s = sub.add_parser("setup", help="Server per SSH einrichten und diesen PC als Gerät eintragen")
    s.add_argument("--host", required=True, help="IP-Adresse oder Hostname des Servers")
    s.add_argument("--user", default="root", help="SSH-Benutzer (Standard: root)")
    s.add_argument("--ssh-port", type=int, default=22)
    s.add_argument("--key", help="SSH-Schlüsseldatei (optional, sonst Passwort)")
    s.add_argument("--vpn-port", type=int, default=51820, help="UDP-Port des VPN (Standard 51820)")
    s.add_argument("--dns", choices=["recursive", "quad9"], default="recursive")
    s.add_argument("--tunnel", default=core.DEFAULT_TUNNEL)
    s.add_argument("--device", help="Gerätename auf dem Server (Standard: Computername)")
    s.add_argument("--mtu", type=int)
    s.add_argument("--connect", action="store_true", help="Danach sofort verbinden")
    s.add_argument("--batch", action="store_true", help="Keine Passwortabfrage (nur SSH-Schlüssel)")
    s.set_defaults(func=cmd_setup)

    s = sub.add_parser("import", help="Vorhandene WireGuard-Konfiguration (.conf) übernehmen")
    s.add_argument("file")
    s.add_argument("--tunnel")
    s.add_argument("--yes", action="store_true")
    s.set_defaults(func=cmd_import)

    s = sub.add_parser("check", help="Konfigurationsdatei nur prüfen")
    s.add_argument("file")
    s.set_defaults(func=cmd_check)

    for name, fn, hlp in (("connect", cmd_connect, "Verbinden"), ("disconnect", cmd_disconnect, "Trennen"),
                          ("status", cmd_status, "Status anzeigen"), ("leaktest", cmd_leaktest, "Leak-Test")):
        s = sub.add_parser(name, help=hlp)
        s.add_argument("tunnel", nargs="?", default=core.DEFAULT_TUNNEL)
        s.set_defaults(func=fn)

    s = sub.add_parser("list", help="Tunnel auflisten")
    s.set_defaults(func=cmd_list)

    s = sub.add_parser("remove", help="Tunnel lokal löschen")
    s.add_argument("tunnel")
    s.add_argument("--yes", action="store_true")
    s.set_defaults(func=cmd_remove)

    s = sub.add_parser("add-device", help="Weiteres Gerät (z. B. Handy) auf dem Server anlegen – zeigt QR-Code")
    s.add_argument("name")
    s.add_argument("tunnel", nargs="?", default=core.DEFAULT_TUNNEL)
    s.set_defaults(func=cmd_add_device)

    s = sub.add_parser("server", help="prvt-vpn-Befehl auf dem Server ausführen (Standard: status)")
    s.add_argument("tunnel", nargs="?", default=core.DEFAULT_TUNNEL)
    s.add_argument("args", nargs="*")
    s.set_defaults(func=cmd_server)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    a = parser.parse_args(argv)
    if not getattr(a, "func", None):
        a = parser.parse_args(["gui"])
    try:
        return a.func(a)
    except (core.PrvtVpnError, remote.RemoteError, winwg.WireGuardError, wgconfig.ConfigError,
            StoreError, OSError) as e:
        print(f"FEHLER: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
