"""Geschützte Ablage der Tunnel-Konfigurationen.

Die Konfiguration enthält den privaten Schlüssel. Sie liegt daher in
``C:\\ProgramData\\PrvtVPN\\tunnels`` und ist per Windows-Berechtigungen (ACL)
nur für SYSTEM und Administratoren lesbar – nicht für normale Programme, die
unter deinem Benutzerkonto laufen (z. B. Browser-Erweiterungen, Malware ohne
Adminrechte).
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .wgconfig import is_valid_tunnel_name


class StoreError(RuntimeError):
    pass


def default_base_dir() -> Path:
    override = os.environ.get("PRVTVPN_DATA_DIR")
    if override:
        return Path(override)
    return Path(os.environ.get("ProgramData") or r"C:\ProgramData") / "PrvtVPN"


@dataclass
class TunnelMeta:
    name: str
    server_host: str = ""
    server_port: int = 0
    ssh_user: str = ""
    ssh_port: int = 22
    ssh_key: str = ""                # Pfad zum SSH-Schlüssel (optional, kein Inhalt!)
    device_name: str = ""
    source: str = "setup"            # "setup" oder "import"
    created: str = ""
    notes: list[str] = field(default_factory=list)


# Besitzer = Administratoren, geschützte DACL (keine Vererbung):
# nur SYSTEM (SY) und Administratoren (BA) haben Zugriff.
_SDDL_DIR = "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
_SDDL_FILE = "O:BAG:SYD:PAI(A;;FA;;;SY)(A;;FA;;;BA)"


def _set_security_windows(path: Path, sddl: str) -> None:
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    sd = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            ctypes.c_wchar_p(sddl), 1, ctypes.byref(sd), None):
        raise StoreError(f"SDDL ungültig ({ctypes.get_last_error()})")
    try:
        owner = ctypes.c_void_p()
        dacl = ctypes.c_void_p()
        present = wintypes.BOOL()
        defaulted = wintypes.BOOL()
        if not advapi32.GetSecurityDescriptorOwner(sd, ctypes.byref(owner), ctypes.byref(defaulted)):
            raise StoreError("Besitzer konnte nicht gelesen werden.")
        if not advapi32.GetSecurityDescriptorDacl(sd, ctypes.byref(present), ctypes.byref(dacl),
                                                  ctypes.byref(defaulted)):
            raise StoreError("DACL konnte nicht gelesen werden.")
        SE_FILE_OBJECT = 1
        OWNER_SECURITY_INFORMATION = 0x1
        DACL_SECURITY_INFORMATION = 0x4
        PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
        advapi32.SetNamedSecurityInfoW.argtypes = [
            wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD,
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        rc = advapi32.SetNamedSecurityInfoW(
            str(path), SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            owner, None, dacl, None)
        if rc != 0:
            raise StoreError(f"Zugriffsrechte für {path} konnten nicht gesetzt werden (Fehler {rc}). "
                             "Läuft das Programm als Administrator?")
    finally:
        kernel32.LocalFree(sd)


def _is_reparse_point(path: Path) -> bool:
    try:
        return path.is_symlink() or path.is_junction()
    except OSError:
        return True


def restrict_acl(path: Path) -> None:
    """Setzt Besitzer + DACL vollständig neu (alte Einträge werden verworfen)."""
    if os.environ.get("PRVTVPN_SKIP_ACL") == "1":      # nur für automatische Tests
        return
    if _is_reparse_point(path):
        raise StoreError(f"{path} ist ein Link/Junction – aus Sicherheitsgründen abgelehnt.")
    if os.name != "nt":
        os.chmod(path, 0o700 if path.is_dir() else 0o600)
        return
    _set_security_windows(path, _SDDL_DIR if path.is_dir() else _SDDL_FILE)


class TunnelStore:
    def __init__(self, base: Path | None = None):
        self.base = Path(base) if base else default_base_dir()
        self.tunnel_dir = self.base / "tunnels"

    def ensure(self) -> None:
        # Bei jedem Schreiben neu setzen: schützt auch, falls jemand den Ordner
        # vorher (ohne Adminrechte) angelegt oder die Rechte verändert hat.
        for d in (self.base, self.tunnel_dir):
            if d.exists() and _is_reparse_point(d):
                raise StoreError(f"{d} ist ein Link/Junction – aus Sicherheitsgründen abgelehnt.")
        self.base.mkdir(parents=True, exist_ok=True)
        restrict_acl(self.base)
        self.tunnel_dir.mkdir(exist_ok=True)
        restrict_acl(self.tunnel_dir)

    def conf_path(self, name: str) -> Path:
        if not is_valid_tunnel_name(name):
            raise StoreError("Ungültiger Tunnelname.")
        return self.tunnel_dir / f"{name}.conf"

    def meta_path(self, name: str) -> Path:
        return self.tunnel_dir / f"{name}.json"

    def _atomic_write(self, path: Path, text: str) -> None:
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-", suffix=".part")
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            restrict_acl(Path(tmp))
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def save(self, meta: TunnelMeta, conf_text: str) -> Path:
        self.ensure()
        path = self.conf_path(meta.name)
        self._atomic_write(path, conf_text)
        self._atomic_write(self.meta_path(meta.name), json.dumps(asdict(meta), indent=2, ensure_ascii=False))
        return path

    def exists(self, name: str) -> bool:
        return self.conf_path(name).is_file()

    def read_conf(self, name: str) -> str:
        return self.conf_path(name).read_text(encoding="utf-8")

    def read_meta(self, name: str) -> TunnelMeta:
        p = self.meta_path(name)
        if not p.is_file():
            return TunnelMeta(name=name, source="unbekannt")
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            known = {k: v for k, v in data.items() if k in TunnelMeta.__dataclass_fields__}
            known["name"] = name
            return TunnelMeta(**known)
        except (ValueError, TypeError):
            return TunnelMeta(name=name, source="unbekannt")

    def list(self) -> list[str]:
        if not self.tunnel_dir.is_dir():
            return []
        return sorted(p.stem for p in self.tunnel_dir.glob("*.conf") if is_valid_tunnel_name(p.stem))

    def delete(self, name: str) -> None:
        """Löscht Konfiguration und Metadaten (überschreibt den Schlüssel vorher)."""
        path = self.conf_path(name)
        if path.is_file():
            try:
                size = path.stat().st_size
                with open(path, "r+b") as fh:
                    fh.write(os.urandom(size))
                    fh.flush()
                    os.fsync(fh.fileno())
            except OSError:
                pass
            path.unlink(missing_ok=True)
        self.meta_path(name).unlink(missing_ok=True)
