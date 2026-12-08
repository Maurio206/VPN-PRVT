"""Grafische Oberfläche (tkinter, in Python enthalten – keine Zusatzpakete)."""

from __future__ import annotations

import os
import queue
import subprocess
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
from typing import Callable

from . import APP_NAME, __version__, core, leaktest, remote, wgconfig, winwg
from .store import StoreError, TunnelStore

ERRORS = (core.PrvtVpnError, remote.RemoteError, winwg.WireGuardError, wgconfig.ConfigError,
          StoreError, OSError)

COL_OK = "#1e8e3e"
COL_BAD = "#c5221f"
COL_WARN = "#e37400"
COL_IDLE = "#5f6368"


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.store = TunnelStore()
        self.events: queue.Queue[Callable[[], None]] = queue.Queue()
        self.busy = False
        self.admin = winwg.is_admin()

        root.title(f"{APP_NAME} {__version__}")
        root.geometry("720x560")
        root.minsize(620, 480)
        try:
            ttk.Style().theme_use("vista")
        except tk.TclError:
            pass

        self._build()
        self.refresh_tunnels()
        self._check_prerequisites()
        root.after(100, self._drain_events)
        root.after(500, self._poll_status)

    # ------------------------------------------------------------------ Aufbau
    def _build(self) -> None:
        pad = {"padx": 10, "pady": 4}
        top = ttk.Frame(self.root)
        top.pack(fill="x", **pad)

        self.status_canvas = tk.Canvas(top, width=26, height=26, highlightthickness=0)
        self.status_canvas.pack(side="left")
        self.status_dot = self.status_canvas.create_oval(3, 3, 23, 23, fill=COL_IDLE, outline="")
        self.status_label = ttk.Label(top, text="Prüfe …", font=("Segoe UI", 16, "bold"))
        self.status_label.pack(side="left", padx=8)

        sel = ttk.Frame(top)
        sel.pack(side="right")
        ttk.Label(sel, text="Tunnel:").pack(side="left")
        self.tunnel_var = tk.StringVar()
        self.tunnel_box = ttk.Combobox(sel, textvariable=self.tunnel_var, state="readonly", width=18)
        self.tunnel_box.pack(side="left", padx=4)

        info = ttk.Frame(self.root)
        info.pack(fill="x", **pad)
        self.info_var = tk.StringVar(value="")
        ttk.Label(info, textvariable=self.info_var, foreground=COL_IDLE).pack(side="left")

        btns = ttk.Frame(self.root)
        btns.pack(fill="x", **pad)
        self.btn_connect = ttk.Button(btns, text="Verbinden", command=self.on_connect, width=16)
        self.btn_connect.pack(side="left")
        self.btn_disconnect = ttk.Button(btns, text="Trennen", command=self.on_disconnect, width=16)
        self.btn_disconnect.pack(side="left", padx=6)
        self.btn_leak = ttk.Button(btns, text="Leak-Test", command=self.on_leaktest, width=16)
        self.btn_leak.pack(side="left")

        ttk.Separator(self.root).pack(fill="x", padx=10, pady=6)

        mgmt = ttk.Frame(self.root)
        mgmt.pack(fill="x", **pad)
        ttk.Button(mgmt, text="Neuen Server einrichten …", command=self.on_setup).pack(side="left")
        ttk.Button(mgmt, text="Konfiguration importieren …", command=self.on_import).pack(side="left", padx=6)
        self.mgmt_more = ttk.Menubutton(mgmt, text="Weitere …")
        menu = tk.Menu(self.mgmt_more, tearoff=False)
        menu.add_command(label="Handy / weiteres Gerät hinzufügen (QR-Code)", command=self.on_add_device)
        menu.add_command(label="Server-Status anzeigen", command=lambda: self.on_server(["status"]))
        menu.add_command(label="Gerät auf dem Server entfernen …", command=self.on_remove_device)
        menu.add_separator()
        menu.add_command(label="Tunnel lokal löschen …", command=self.on_remove)
        menu.add_command(label="Datenordner öffnen", command=self.on_open_folder)
        self.mgmt_more["menu"] = menu
        self.mgmt_more.pack(side="left")

        logf = ttk.LabelFrame(self.root, text="Protokoll")
        logf.pack(fill="both", expand=True, padx=10, pady=8)
        self.log_text = tk.Text(logf, height=12, wrap="word", state="disabled",
                                font=("Consolas", 9), relief="flat", background="#fafafa")
        scroll = ttk.Scrollbar(logf, command=self.log_text.yview)
        self.log_text["yscrollcommand"] = scroll.set
        scroll.pack(side="right", fill="y")
        self.log_text.pack(fill="both", expand=True)
        for tag, col in (("ok", COL_OK), ("fehler", COL_BAD), ("warnung", COL_WARN)):
            self.log_text.tag_configure(tag, foreground=col)

        self.hint_var = tk.StringVar(value="")
        ttk.Label(self.root, textvariable=self.hint_var, foreground=COL_WARN, wraplength=680).pack(
            fill="x", padx=10, pady=(0, 8))

    # ------------------------------------------------------------------ Hilfen
    def log(self, msg: str, tag: str | None = None) -> None:
        """Thread-sicher: hängt eine Zeile an das Protokoll an."""
        def do() -> None:
            self.log_text["state"] = "normal"
            self.log_text.insert("end", msg + "\n", (tag,) if tag else ())
            self.log_text.see("end")
            self.log_text["state"] = "disabled"
        self.events.put(do)

    def _drain_events(self) -> None:
        try:
            while True:
                self.events.get_nowait()()
        except queue.Empty:
            pass
        self.root.after(100, self._drain_events)

    def run_bg(self, title: str, fn: Callable[[], object], done: Callable[[object], None] | None = None) -> None:
        if self.busy:
            messagebox.showinfo(APP_NAME, "Bitte warten – es läuft noch ein Vorgang.")
            return
        self.busy = True
        self.root.config(cursor="watch")
        self.log(f"— {title} —")

        def worker() -> None:
            try:
                res = fn()
                if done:
                    self.events.put(lambda: done(res))
            except ERRORS as e:
                err = str(e)
                self.log(f"FEHLER: {err}", "fehler")
                self.events.put(lambda: messagebox.showerror(APP_NAME, err))
            except Exception as e:  # unerwartet – trotzdem anzeigen statt still abstürzen
                err = f"{type(e).__name__}: {e}"
                self.log(f"Unerwarteter Fehler: {err}", "fehler")
                self.events.put(lambda: messagebox.showerror(APP_NAME, err))
            finally:
                def fin() -> None:
                    self.busy = False
                    self.root.config(cursor="")
                    self.refresh_tunnels(keep=True)
                self.events.put(fin)

        threading.Thread(target=worker, daemon=True).start()

    def current(self) -> str | None:
        name = self.tunnel_var.get()
        return name or None

    def refresh_tunnels(self, keep: bool = False, select: str | None = None) -> None:
        names = self.store.list()
        self.tunnel_box["values"] = names
        cur = select or (self.tunnel_var.get() if keep else None)
        if cur in names:
            self.tunnel_var.set(cur)
        elif names:
            self.tunnel_var.set(names[0])
        else:
            self.tunnel_var.set("")

    def _check_prerequisites(self) -> None:
        hints = []
        if not self.admin:
            hints.append("Ohne Administratorrechte gestartet – Verbinden/Trennen funktioniert nicht. "
                         "Bitte über 'Prvt-VPN starten.cmd' öffnen.")
        if not winwg.is_installed():
            hints.append("WireGuard für Windows fehlt. Installation: https://www.wireguard.com/install/ "
                         "oder in PowerShell: winget install --id WireGuard.WireGuard -e")
        self.hint_var.set("\n".join(hints))
        if not self.store.list():
            self.log("Willkommen! Noch kein Tunnel vorhanden.")
            self.log("→ 'Neuen Server einrichten …' richtet deinen eigenen VPN-Server per SSH ein,")
            self.log("→ oder 'Konfiguration importieren …' für eine vorhandene WireGuard-Datei (z. B. FRITZ!Box).")

    # ------------------------------------------------------------------ Status
    def _poll_status(self) -> None:
        name = self.current()

        def work() -> None:
            try:
                st = core.status(name) if name else None
            except ERRORS:
                st = None
            self.events.put(lambda: self._show_status(st))

        threading.Thread(target=work, daemon=True).start()
        self.root.after(2500, self._poll_status)

    def _show_status(self, st: core.Status | None) -> None:
        if st is None:
            color, text, info = COL_IDLE, "Kein Tunnel", "Richte einen Server ein oder importiere eine Konfiguration."
        elif st.connected:
            age = st.stats.handshake_age if st.stats else None
            if st.healthy:
                color, text = COL_OK, "Geschützt"
            elif st.stats is None:
                color, text = COL_OK, "Verbunden"
            else:
                color, text = COL_WARN, "Verbunden – keine Antwort vom Server"
            parts = []
            if st.meta and st.meta.server_host:
                parts.append(f"Server {st.meta.server_host}")
            if age is not None:
                parts.append(f"Handshake vor {age:.0f} s")
            if st.stats:
                parts.append(f"↓ {winwg.format_bytes(st.stats.rx_bytes)}  ↑ {winwg.format_bytes(st.stats.tx_bytes)}")
            parts.append("Kill-Switch aktiv")
            info = "   ·   ".join(parts)
        else:
            color, text = COL_BAD, "Getrennt – nicht geschützt"
            info = f"Server {st.meta.server_host}" if st.meta and st.meta.server_host else ""
        self.status_canvas.itemconfigure(self.status_dot, fill=color)
        self.status_label.configure(text=text)
        self.info_var.set(info)
        connected = bool(st and st.connected)
        self.btn_connect.state(["disabled"] if connected or st is None else ["!disabled"])
        self.btn_disconnect.state(["!disabled"] if connected else ["disabled"])

    # ------------------------------------------------------------------ Aktionen
    def on_connect(self) -> None:
        name = self.current()
        if name:
            self.run_bg("Verbinden", lambda: core.connect(name, self.store, log=self.log),
                        lambda _r: self.log("Tipp: Mit 'Leak-Test' prüfen, ob alles dicht ist.", "ok"))

    def on_disconnect(self) -> None:
        name = self.current()
        if not name:
            return
        if not messagebox.askyesno(APP_NAME, "Wirklich trennen?\n\nDanach läuft dein Internetverkehr wieder "
                                             "UNGESCHÜTZT über das aktuelle Netzwerk."):
            return
        self.run_bg("Trennen", lambda: core.disconnect(name, log=self.log))

    def on_leaktest(self) -> None:
        name = self.current()
        if not name:
            return

        def done(results: object) -> None:
            assert isinstance(results, list)
            for r in results:
                self.log(str(r), r.status if r.status in ("ok", "fehler", "warnung") else None)
            self.log("=> " + leaktest.summary(results))

        self.run_bg("Leak-Test", lambda: core.run_leaktest(name, self.store), done)

    def on_setup(self) -> None:
        SetupDialog(self)

    def on_import(self) -> None:
        path = filedialog.askopenfilename(title="WireGuard-Konfiguration wählen",
                                          filetypes=[("WireGuard", "*.conf"), ("Alle Dateien", "*.*")])
        if not path:
            return
        try:
            pv = core.preview_import(Path(path))
        except ERRORS as e:
            messagebox.showerror(APP_NAME, str(e))
            return
        lines = [str(f) for f in pv.findings] or ["Keine Auffälligkeiten."]
        if wgconfig.has_errors(pv.findings):
            messagebox.showerror(APP_NAME, "Import nicht möglich:\n\n" + "\n".join(lines))
            return
        name = simpledialog.askstring(APP_NAME, "Prüfergebnis:\n\n" + "\n".join(lines) +
                                      "\n\nName für den Tunnel:", initialvalue=pv.tunnel, parent=self.root)
        if not name:
            return
        if not wgconfig.is_valid_tunnel_name(name):
            messagebox.showerror(APP_NAME, "Ungültiger Name (erlaubt: A-Z a-z 0-9 _ = + . -, max. 32 Zeichen).")
            return
        if self.store.exists(name) and not messagebox.askyesno(APP_NAME, f"'{name}' existiert schon. Ersetzen?"):
            return
        pv.tunnel = name
        try:
            p = core.commit_import(pv, self.store)
        except ERRORS as e:
            messagebox.showerror(APP_NAME, str(e))
            return
        self.log(f"Importiert: {name} ({p})", "ok")
        self.refresh_tunnels(select=name)

    def _meta(self):
        name = self.current()
        if not name:
            messagebox.showinfo(APP_NAME, "Kein Tunnel ausgewählt.")
            return None
        meta = self.store.read_meta(name)
        if not meta.ssh_user or not meta.server_host:
            messagebox.showinfo(APP_NAME, "Dieser Tunnel wurde importiert – Server-Zugang ist nicht bekannt.")
            return None
        return meta

    def on_add_device(self) -> None:
        meta = self._meta()
        if not meta:
            return
        dev = simpledialog.askstring(APP_NAME, "Name des neuen Geräts (z. B. handy):", parent=self.root)
        if not dev:
            return
        dev = remote.sanitize_device_name(dev)
        try:
            remote.open_server_console(core.target_from_meta(meta),
                                       ["add-peer", dev, "--generate", "--endpoint", meta.server_host])
            self.log(f"Konsolenfenster geöffnet: QR-Code für '{dev}' mit der WireGuard-App scannen.")
        except ERRORS as e:
            messagebox.showerror(APP_NAME, str(e))

    def on_remove_device(self) -> None:
        meta = self._meta()
        if not meta:
            return
        dev = simpledialog.askstring(APP_NAME, "Welches Gerät soll auf dem Server entfernt werden?\n"
                                     "(Namen siehe 'Server-Status')", parent=self.root)
        if not dev:
            return
        self.on_server(["remove-peer", remote.sanitize_device_name(dev)])

    def on_server(self, args: list[str]) -> None:
        meta = self._meta()
        if not meta:
            return
        try:
            remote.open_server_console(core.target_from_meta(meta), args)
        except ERRORS as e:
            messagebox.showerror(APP_NAME, str(e))

    def on_remove(self) -> None:
        name = self.current()
        if not name:
            return
        if not messagebox.askyesno(APP_NAME, f"Tunnel '{name}' lokal löschen?\n\nDer private Schlüssel dieses PCs "
                                             "wird gelöscht. Das kann nicht rückgängig gemacht werden."):
            return
        self.run_bg("Löschen", lambda: core.remove(name, self.store, log=self.log))

    def on_open_folder(self) -> None:
        d = self.store.base
        if d.is_dir():
            subprocess.Popen(["explorer.exe", str(d)])
        else:
            messagebox.showinfo(APP_NAME, f"Ordner existiert noch nicht: {d}")


class SetupDialog:
    def __init__(self, app: App):
        self.app = app
        w = self.win = tk.Toplevel(app.root)
        w.title("Eigenen VPN-Server einrichten")
        w.transient(app.root)
        w.resizable(False, False)
        frm = ttk.Frame(w, padding=14)
        frm.pack(fill="both", expand=True)

        intro = ("Du brauchst einen Server mit Debian 12/13, Ubuntu 22.04/24.04 oder Raspberry Pi OS,\n"
                 "z. B. einen günstigen Cloud-Server (VPS, ca. 4–5 €/Monat). Das Programm verbindet sich\n"
                 "per SSH, installiert WireGuard, Firewall und privaten DNS und trägt diesen PC ein.\n"
                 "Dein privater Schlüssel wird hier erzeugt und verlässt diesen PC nie.")
        ttk.Label(frm, text=intro, justify="left").grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 10))

        self.v = {
            "host": tk.StringVar(), "user": tk.StringVar(value="root"), "ssh_port": tk.StringVar(value="22"),
            "key": tk.StringVar(), "vpn_port": tk.StringVar(value="51820"), "dns": tk.StringVar(value="recursive"),
            "tunnel": tk.StringVar(value=core.DEFAULT_TUNNEL), "device": tk.StringVar(value=remote.default_device_name()),
            "connect": tk.BooleanVar(value=True),
        }
        rows = [
            ("Server-Adresse (IP oder Name):", "host"),
            ("SSH-Benutzer:", "user"),
            ("SSH-Port:", "ssh_port"),
            ("SSH-Schlüssel (optional):", "key"),
            ("VPN-Port (UDP):", "vpn_port"),
            ("Tunnelname:", "tunnel"),
            ("Gerätename:", "device"),
        ]
        r = 1
        for label, key in rows:
            ttk.Label(frm, text=label).grid(row=r, column=0, sticky="w", pady=2)
            e = ttk.Entry(frm, textvariable=self.v[key], width=36)
            e.grid(row=r, column=1, sticky="we", pady=2)
            if key == "key":
                ttk.Button(frm, text="…", width=3, command=self._pick_key).grid(row=r, column=2, padx=4)
            if key == "host":
                e.focus_set()
            r += 1
        ttk.Label(frm, text="DNS:").grid(row=r, column=0, sticky="nw", pady=2)
        dnsf = ttk.Frame(frm)
        dnsf.grid(row=r, column=1, sticky="w")
        ttk.Radiobutton(dnsf, text="Eigener Resolver auf dem Server (keine Fremdfirma)", value="recursive",
                        variable=self.v["dns"]).pack(anchor="w")
        ttk.Radiobutton(dnsf, text="Quad9, verschlüsselt (DNS-over-TLS) vom Server aus", value="quad9",
                        variable=self.v["dns"]).pack(anchor="w")
        r += 1
        ttk.Checkbutton(frm, text="Danach sofort verbinden", variable=self.v["connect"]).grid(
            row=r, column=1, sticky="w", pady=(6, 0))
        r += 1
        note = ("Ohne SSH-Schlüssel öffnet sich ein schwarzes Fenster für das Server-Passwort.\n"
                "Tipp: Wenn dein Netz UDP 51820 blockiert, nimm Port 443.")
        ttk.Label(frm, text=note, foreground=COL_IDLE, justify="left").grid(row=r, column=0, columnspan=3,
                                                                           sticky="w", pady=(8, 0))
        r += 1
        bf = ttk.Frame(frm)
        bf.grid(row=r, column=0, columnspan=3, sticky="e", pady=(12, 0))
        ttk.Button(bf, text="Abbrechen", command=w.destroy).pack(side="right")
        ttk.Button(bf, text="Einrichten", command=self._go).pack(side="right", padx=6)
        w.bind("<Return>", lambda _e: self._go())
        w.bind("<Escape>", lambda _e: w.destroy())
        w.grab_set()

    def _pick_key(self) -> None:
        start = Path(os.path.expanduser("~")) / ".ssh"
        p = filedialog.askopenfilename(parent=self.win, title="Privaten SSH-Schlüssel wählen",
                                       initialdir=str(start) if start.is_dir() else None)
        if p:
            self.v["key"].set(p)

    def _go(self) -> None:
        g = {k: (v.get().strip() if isinstance(v, tk.StringVar) else v.get()) for k, v in self.v.items()}
        try:
            target = remote.ServerTarget(
                host=g["host"], ssh_user=g["user"], ssh_port=int(g["ssh_port"]),
                ssh_key=Path(g["key"]) if g["key"] else None,
                vpn_port=int(g["vpn_port"]), dns_mode=g["dns"])
            target.validate()
        except ValueError:
            messagebox.showerror(APP_NAME, "Ports müssen Zahlen sein.", parent=self.win)
            return
        except remote.RemoteError as e:
            messagebox.showerror(APP_NAME, str(e), parent=self.win)
            return
        tunnel = g["tunnel"]
        if not wgconfig.is_valid_tunnel_name(tunnel):
            messagebox.showerror(APP_NAME, "Ungültiger Tunnelname.", parent=self.win)
            return
        if self.app.store.exists(tunnel) and not messagebox.askyesno(
                APP_NAME, f"Tunnel '{tunnel}' existiert schon und wird ersetzt. Fortfahren?", parent=self.win):
            return
        connect = bool(g["connect"])
        device = g["device"]
        self.win.destroy()
        app = self.app

        def work() -> None:
            # Ein bestehender, aktiver Tunnel mit gleichem Namen muss getrennt werden,
            # damit die neue Konfiguration greift (SSH soll dabei ungetunnelt laufen).
            core.setup_server(target, tunnel=tunnel, device=device, store=app.store, log=app.log)
            if connect:
                if winwg.service_state(tunnel) != "NONE":
                    winwg.uninstall_tunnel(tunnel)
                core.connect(tunnel, app.store, log=app.log)

        app.run_bg("Server einrichten", work,
                   lambda _r: (app.log("Einrichtung abgeschlossen.", "ok"), app.refresh_tunnels(select=tunnel)))


def main() -> None:
    root = tk.Tk()
    App(root)
    root.mainloop()
