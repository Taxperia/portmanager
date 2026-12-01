"""Cross-platform güvenlik duvarı backend'i.

- Windows : PowerShell New/Remove-NetFirewallRule (netsh fallback)
- Linux   : ufw varsa ufw, yoksa iptables
- macOS   : pf anchor (/etc/pf.anchors/portmanager)

Kurallar "PortManager-BLOCK-{PROTO}-{port}-{dir}" adlandırılır; oluşturulan
kurallar ~/.portmanager/rules.json kayıt dosyasında da tutulur.
"""

import json
import subprocess
from datetime import datetime
from pathlib import Path

from .system import IS_LINUX, IS_MACOS, IS_WINDOWS, firewall_tool, is_elevated

RULE_PREFIX = "PortManager-"
STATE_DIR = Path.home() / ".portmanager"
STATE_FILE = STATE_DIR / "rules.json"

VALID_PROTOCOLS = {"TCP", "UDP"}
VALID_DIRECTIONS = {"in", "out"}


# --- Genel yardımcılar ------------------------------------------------------

def _validate(port: int, protocol: str, direction: str) -> None:
    if not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Geçersiz port: {port!r}")
    if protocol not in VALID_PROTOCOLS:
        raise ValueError(f"Geçersiz protokol: {protocol!r} (TCP|UDP)")
    if direction not in VALID_DIRECTIONS:
        raise ValueError(f"Geçersiz yön: {direction!r} (in|out)")


def rule_name(port: int, protocol: str, direction: str) -> str:
    return f"{RULE_PREFIX}BLOCK-{protocol}-{port}-{direction}"


def parse_rule_name(name: str) -> dict | None:
    """Kural adını çözümler; PortManager adı değilse None döndürür."""
    if not name.startswith(RULE_PREFIX):
        return None
    parts = name.split("-")  # PortManager | BLOCK | TCP | 8080 | in
    if len(parts) != 5 or parts[1] != "BLOCK":
        return None
    try:
        return {"port": int(parts[3]), "protocol": parts[2], "direction": parts[4]}
    except ValueError:
        return None


def _run(cmd: list[str], timeout: int = 20) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except FileNotFoundError:
        return 127, "", f"Komut bulunamadı: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", "Komut zaman aşımına uğradı"
    except Exception as exc:  # noqa: BLE001
        return 1, "", str(exc)


def _elevation_error() -> dict:
    if IS_WINDOWS:
        return {
            "ok": False,
            "code": "ELEVATION_REQUIRED",
            "message": "Güvenlik duvarı kuralları için yönetici yetkisi gerekli. "
            "Uygulamayı yönetici olarak çalıştırın (üst bantaki 'Yönetici olarak "
            "yeniden başlat' butonunu kullanabilirsiniz).",
        }
    return {
        "ok": False,
        "code": "ELEVATION_REQUIRED",
        "message": "Güvenlik duvarı kuralları için root yetkisi gerekli: sudo python3 run.py",
    }


# --- Kural kayıt dosyası (cross-platform "yönetilen kurallar" listesi) ------

def _load_registry() -> list[dict]:
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return []


def _save_registry(rules: list[dict]) -> None:
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        STATE_FILE.write_text(json.dumps(rules, indent=2, ensure_ascii=False), encoding="utf-8")
    except OSError as exc:
        # Kayıt dosyası kritik değil; kural zaten uygulanmış olabilir
        print(f"[PortManager] Kural kayıt dosyası yazılamadı: {exc}")


def _register(rule: dict) -> None:
    rules = _load_registry()
    if not any(r.get("name") == rule["name"] for r in rules):
        rules.append(rule)
        _save_registry(rules)


def _unregister(name: str) -> None:
    rules = [r for r in _load_registry() if r.get("name") != name]
    _save_registry(rules)


# --- Windows backend ---------------------------------------------------------

def _win_add(port: int, protocol: str, direction: str) -> dict:
    name = rule_name(port, protocol, direction)
    if firewall_tool() == "powershell":
        pdir = "Inbound" if direction == "in" else "Outbound"
        ps = (
            f"try {{ New-NetFirewallRule -DisplayName '{name}' -Direction {pdir} -Action Block "
            f"-Protocol {protocol} -LocalPort {port} -ErrorAction Stop | Out-Null; 'OK' }} "
            f"catch {{ Write-Output ('ERR: ' + $_.Exception.Message) }}"
        )
        rc, out, err = _run(["powershell", "-NoProfile", "-Command", ps])
        if rc == 0 and out.strip() == "OK":
            return {"ok": True, "name": name, "message": f"{name} kuralı eklendi."}
        message = out.strip() or err.strip() or f"netsh/PowerShell hatası (rc={rc})"
        return {"ok": False, "name": name, "message": message}

    if firewall_tool() == "netsh":
        cmd = [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={name}", f"dir={direction}", "action=block",
            f"protocol={protocol}", f"localport={port}",
        ]
        rc, out, err = _run(cmd)
        if rc == 0:
            return {"ok": True, "name": name, "message": f"{name} kuralı eklendi (netsh)."}
        return {"ok": False, "name": name, "message": out.strip() or err.strip() or "netsh başarısız"}

    return {"ok": False, "name": name, "message": "Uygun firewall aracı bulunamadı (powershell/netsh)."}


def _win_remove(port: int, protocol: str, direction: str) -> dict:
    name = rule_name(port, protocol, direction)
    if firewall_tool() == "powershell":
        ps = (
            f"if (Get-NetFirewallRule -DisplayName '{name}' -ErrorAction SilentlyContinue) {{ "
            f"Remove-NetFirewallRule -DisplayName '{name}' -ErrorAction Stop; 'REMOVED' }} "
            f"else {{ 'NOT_FOUND' }}"
        )
        rc, out, err = _run(["powershell", "-NoProfile", "-Command", ps])
        if rc == 0 and out.strip() == "REMOVED":
            return {"ok": True, "name": name, "message": f"{name} kuralı kaldırıldı."}
        if rc == 0 and out.strip() == "NOT_FOUND":
            return {"ok": True, "name": name, "message": f"{name} kuralı zaten yok."}
        return {"ok": False, "name": name, "message": out.strip() or err.strip() or "PowerShell hatası"}

    rc, out, err = _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"])
    if rc == 0:
        return {"ok": True, "name": name, "message": f"{name} kuralı kaldırıldı (netsh)."}
    return {"ok": False, "name": name, "message": out.strip() or err.strip() or "netsh başarısız"}


def _win_list() -> list[str]:
    """Windows'ta canlı olarak PortManager kurallarını listeler."""
    if firewall_tool() == "powershell":
        ps = "Get-NetFirewallRule -DisplayName 'PortManager-*' -ErrorAction SilentlyContinue | "
        ps += "Select-Object -ExpandProperty DisplayName"
        rc, out, _ = _run(["powershell", "-NoProfile", "-Command", ps])
        if rc == 0:
            return [line.strip() for line in out.splitlines() if line.strip().startswith(RULE_PREFIX)]
        return []
    # netsh fallback: kayıtlı adları canlılığını "show rule name=" ile doğrula
    names = []
    for entry in _load_registry():
        rc, _, _ = _run(["netsh", "advfirewall", "firewall", "show", "rule", f"name={entry['name']}"])
        if rc == 0:
            names.append(entry["name"])
    return names


# --- Linux backend -----------------------------------------------------------

def _linux_backend() -> str | None:
    return firewall_tool()  # "ufw" | "iptables" | None


def _linux_add(port: int, protocol: str, direction: str) -> dict:
    name = rule_name(port, protocol, direction)
    proto_l = protocol.lower()
    backend = _linux_backend()

    if backend == "ufw":
        cmd = ["ufw", "deny", "in" if direction == "in" else "out", f"{port}/{proto_l}"]
        rc, out, err = _run(cmd)
        if rc == 0:
            return {"ok": True, "name": name, "message": f"ufw: {port}/{proto_l} ({direction}) engellendi."}
        return {"ok": False, "name": name, "message": out.strip() or err.strip() or "ufw başarısız"}

    if backend == "iptables":
        if direction == "in":
            cmd = ["iptables", "-A", "INPUT", "-p", proto_l, "--dport", str(port), "-j", "DROP"]
        else:
            cmd = ["iptables", "-A", "OUTPUT", "-p", proto_l, "--sport", str(port), "-j", "DROP"]
        rc, out, err = _run(cmd)
        if rc == 0:
            return {"ok": True, "name": name, "message": f"iptables: {port}/{proto_l} ({direction}) DROP kuralı eklendi."}
        return {"ok": False, "name": name, "message": out.strip() or err.strip() or "iptables başarısız"}

    return {"ok": False, "name": name, "message": "ufw veya iptables bulunamadı."}


def _linux_remove(port: int, protocol: str, direction: str) -> dict:
    name = rule_name(port, protocol, direction)
    proto_l = protocol.lower()
    backend = _linux_backend()

    if backend == "ufw":
        cmd = ["ufw", "delete", "deny", "in" if direction == "in" else "out", f"{port}/{proto_l}"]
        rc, out, err = _run(cmd)
        msg = out.strip() or err.strip()
        if rc == 0 and "could not" not in msg.lower():
            return {"ok": True, "name": name, "message": f"ufw: {port}/{proto_l} ({direction}) kuralı kaldırıldı."}
        if "could not" in msg.lower():
            return {"ok": True, "name": name, "message": f"ufw: {port}/{proto_l} kuralı zaten yok."}
        return {"ok": False, "name": name, "message": msg or "ufw başarısız"}

    if backend == "iptables":
        if direction == "in":
            cmd = ["iptables", "-D", "INPUT", "-p", proto_l, "--dport", str(port), "-j", "DROP"]
        else:
            cmd = ["iptables", "-D", "OUTPUT", "-p", proto_l, "--sport", str(port), "-j", "DROP"]
        rc, out, err = _run(cmd)
        if rc == 0:
            return {"ok": True, "name": name, "message": "iptables: kural kaldırıldı."}
        msg = out.strip() or err.strip()
        if "bad rule" in msg.lower() or "does a matching rule exist" in msg.lower():
            return {"ok": True, "name": name, "message": "iptables: kural zaten yok."}
        return {"ok": False, "name": name, "message": msg or "iptables başarısız"}

    return {"ok": False, "name": name, "message": "ufw veya iptables bulunamadı."}


def _linux_active(port: int, protocol: str, direction: str) -> bool:
    proto_l = protocol.lower()
    backend = _linux_backend()
    if backend == "ufw":
        rc, out, _ = _run(["ufw", "status"])
        if rc != 0:
            return False
        for line in out.splitlines():
            if f"{port}/{proto_l}" in line and "DENY" in line.upper():
                dir_token = "IN" if direction == "in" else "OUT"
                if dir_token in line.upper():
                    return True
        return False
    if backend == "iptables":
        rc, out, _ = _run(["iptables", "-S"])
        if rc != 0:
            return False
        chain = "INPUT" if direction == "in" else "OUTPUT"
        dport = "--dport" if direction == "in" else "--sport"
        for line in out.splitlines():
            if (
                chain in line
                and f"-p {proto_l}" in line
                and f"{dport} {port}" in line
                and "-j DROP" in line
            ):
                return True
        return False
    return False


# --- macOS backend (pf) ------------------------------------------------------

PF_ANCHOR = Path("/etc/pf.anchors/portmanager")
PF_CONF = Path("/etc/pf.conf")
PF_CONF_MARKER_BEGIN = "# --- PortManager baslangic"
PF_CONF_MARKER_END = "# --- PortManager bitis"


def _pf_rule_line(port: int, protocol: str, direction: str) -> str:
    proto_l = protocol.lower()
    if direction == "in":
        return f"block drop in proto {proto_l} from any to any port {port}"
    return f"block drop out proto {proto_l} from any port {port} to any"


def _pf_ensure_setup() -> str | None:
    """Anchor dosyasını ve pf.conf referansını hazırlar; hata mesajı veya None."""
    try:
        if not PF_ANCHOR.exists():
            PF_ANCHOR.write_text("# PortManager yönetilen pf kuralları\n", encoding="utf-8")
        conf = PF_CONF.read_text(encoding="utf-8") if PF_CONF.exists() else ""
        if 'anchor "portmanager"' not in conf:
            block = (
                f"\n{PF_CONF_MARKER_BEGIN}\n"
                'anchor "portmanager"\n'
                f'load anchor "portmanager" from "{PF_ANCHOR}"\n'
                f"{PF_CONF_MARKER_END}\n"
            )
            with open(PF_CONF, "a", encoding="utf-8") as fh:
                fh.write(block)
        # Kuralları yükle
        rc, _, err = _run(["pfctl", "-f", str(PF_CONF)])
        if rc != 0:
            return f"pfctl yüklemesi başarısız: {err.strip()}"
        return None
    except OSError as exc:
        return f"pf dosyaları güncellenemedi (root gerekli): {exc}"


def _pf_add(port: int, protocol: str, direction: str) -> dict:
    name = rule_name(port, protocol, direction)
    if not is_elevated():
        return {"ok": False, "name": name, "message": "pf kural eklemek için root gerekli: sudo python3 run.py"}
    setup_error = _pf_ensure_setup()
    if setup_error:
        return {"ok": False, "name": name, "message": setup_error}
    line = _pf_rule_line(port, protocol, direction)
    try:
        content = PF_ANCHOR.read_text(encoding="utf-8")
        if line in content.splitlines():
            return {"ok": True, "name": name, "message": "pf kuralı zaten mevcut."}
        with open(PF_ANCHOR, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        rc, _, err = _run(["pfctl", "-f", str(PF_CONF)])
        if rc != 0:
            return {"ok": False, "name": name, "message": f"pfctl yeniden yükleme hatası: {err.strip()}"}
        return {"ok": True, "name": name, "message": f"pf: {port}/{protocol} ({direction}) engellendi."}
    except OSError as exc:
        return {"ok": False, "name": name, "message": f"Anchor dosyası yazılamadı: {exc}"}


def _pf_remove(port: int, protocol: str, direction: str) -> dict:
    name = rule_name(port, protocol, direction)
    if not is_elevated():
        return {"ok": False, "name": name, "message": "pf kural kaldırmak için root gerekli: sudo python3 run.py"}
    try:
        if not PF_ANCHOR.exists():
            return {"ok": True, "name": name, "message": "pf kuralı zaten yok (anchor dosyası mevcut değil)."}
        line = _pf_rule_line(port, protocol, direction)
        lines = [ln for ln in PF_ANCHOR.read_text(encoding="utf-8").splitlines() if ln.strip() != line]
        PF_ANCHOR.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        _run(["pfctl", "-f", str(PF_CONF)])
        return {"ok": True, "name": name, "message": f"pf: {port}/{protocol} ({direction}) kuralı kaldırıldı."}
    except OSError as exc:
        return {"ok": False, "name": name, "message": f"Anchor dosyası güncellenemedi: {exc}"}


def _pf_active(port: int, protocol: str, direction: str) -> bool:
    try:
        if not PF_ANCHOR.exists():
            return False
        line = _pf_rule_line(port, protocol, direction)
        return line in PF_ANCHOR.read_text(encoding="utf-8").splitlines()
    except OSError:
        return False


# --- Genel API ---------------------------------------------------------------

def _backend_add(port: int, protocol: str, direction: str) -> dict:
    if IS_WINDOWS:
        return _win_add(port, protocol, direction)
    if IS_LINUX:
        return _linux_add(port, protocol, direction)
    if IS_MACOS:
        return _pf_add(port, protocol, direction)
    return {"ok": False, "name": "?", "message": "Desteklenmeyen platform."}


def _backend_remove(port: int, protocol: str, direction: str) -> dict:
    if IS_WINDOWS:
        return _win_remove(port, protocol, direction)
    if IS_LINUX:
        return _linux_remove(port, protocol, direction)
    if IS_MACOS:
        return _pf_remove(port, protocol, direction)
    return {"ok": False, "name": "?", "message": "Desteklenmeyen platform."}


def _backend_active(port: int, protocol: str, direction: str) -> bool:
    if IS_WINDOWS:
        return rule_name(port, protocol, direction) in _win_list()
    if IS_LINUX:
        return _linux_active(port, protocol, direction)
    if IS_MACOS:
        return _pf_active(port, protocol, direction)
    return False


def block_port(port: int, protocol: str = "TCP", direction: str = "in") -> dict:
    """Portu güvenlik duvarında engeller. protocol='BOTH' → TCP ve UDP ayrı ayrı."""
    protocols = ["TCP", "UDP"] if protocol == "BOTH" else [protocol]
    if protocol == "BOTH" and (direction not in VALID_DIRECTIONS or not isinstance(port, int)):
        raise ValueError("Geçersiz istek")

    if not firewall_tool():
        return {"ok": False, "results": [], "message": "Bu platformda kullanılabilir güvenlik duvarı aracı bulunamadı."}
    if not is_elevated():
        return {"ok": False, "results": [], "message": _elevation_error()["message"]}

    results = []
    for proto in protocols:
        _validate(port, proto, direction)
        result = _backend_add(port, proto, direction)
        result.update({"port": port, "protocol": proto, "direction": direction})
        if result["ok"]:
            _register(
                {
                    "name": result["name"],
                    "port": port,
                    "protocol": proto,
                    "direction": direction,
                    "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                }
            )
        results.append(result)

    ok = all(r["ok"] for r in results)
    message = "; ".join(r["message"] for r in results)
    return {"ok": ok, "results": results, "message": message}


def unblock_port(port: int, protocol: str = "TCP", direction: str = "in") -> dict:
    """Engelleme kuralını kaldırır. protocol='BOTH' → TCP ve UDP ayrı ayrı."""
    protocols = ["TCP", "UDP"] if protocol == "BOTH" else [protocol]

    if not firewall_tool():
        return {"ok": False, "results": [], "message": "Bu platformda kullanılabilir güvenlik duvarı aracı bulunamadı."}
    if not is_elevated():
        return {"ok": False, "results": [], "message": _elevation_error()["message"]}

    results = []
    for proto in protocols:
        _validate(port, proto, direction)
        result = _backend_remove(port, proto, direction)
        result.update({"port": port, "protocol": proto, "direction": direction})
        if result["ok"]:
            _unregister(rule_name(port, proto, direction))
        results.append(result)

    ok = all(r["ok"] for r in results)
    message = "; ".join(r["message"] for r in results)
    return {"ok": ok, "results": results, "message": message}


def list_rules() -> dict:
    """PortManager tarafından yönetilen kuralları (canlı doğrulamayla) listeler."""
    rules: list[dict] = []
    seen: set[str] = set()

    if IS_WINDOWS:
        live_names = _win_list()
        for name in live_names:
            parsed = parse_rule_name(name)
            if not parsed:
                continue
            seen.add(name)
            rules.append(
                {
                    "name": name,
                    **parsed,
                    "active": True,
                    "created_at": None,
                }
            )

    # Kayıt dosyasındaki kurallar (Windows'ta canlı listede olmayanlar inactive işaretlenir)
    for entry in _load_registry():
        name = entry.get("name", "")
        if name in seen:
            for r in rules:
                if r["name"] == name:
                    r["created_at"] = entry.get("created_at")
            continue
        parsed = parse_rule_name(name)
        if not parsed:
            continue
        active = _backend_active(parsed["port"], parsed["protocol"], parsed["direction"])
        seen.add(name)
        rules.append({"name": name, **parsed, "active": active, "created_at": entry.get("created_at")})

    # Kayıt dosyasında olmayan ama hâlâ aktif olmayan kayıtları temizle
    stale = [e["name"] for e in _load_registry() if e["name"] not in seen]
    if stale:
        for name in stale:
            parsed = parse_rule_name(name)
            if parsed and not _backend_active(parsed["port"], parsed["protocol"], parsed["direction"]):
                _unregister(name)

    rules.sort(key=lambda r: (r["port"], r["protocol"], r["direction"]))
    return {"rules": rules}
