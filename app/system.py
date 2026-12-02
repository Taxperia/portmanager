"""Platform, yetki ve firewall aracı tespiti."""

import base64
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

IS_WINDOWS = sys.platform == "win32"
IS_MACOS = sys.platform == "darwin"
IS_LINUX = sys.platform.startswith("linux")
IS_FROZEN = getattr(sys, "frozen", False)


def is_elevated() -> bool:
    """Sürecin yönetici (Windows) / root (Unix) yetkisiyle çalışıp çalışmadığını döndürür."""
    if IS_WINDOWS:
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def firewall_tool() -> str | None:
    """Platformda kullanılabilir firewall mekanizmasının adını döndürür."""
    if IS_WINDOWS:
        if shutil.which("powershell"):
            return "powershell"
        if shutil.which("netsh"):
            return "netsh"
        return None
    if IS_MACOS:
        return "pf" if shutil.which("pfctl") else None
    if IS_LINUX:
        if shutil.which("ufw"):
            return "ufw"
        if shutil.which("iptables"):
            return "iptables"
    return None


def system_info(*, can_relaunch: bool = False) -> dict:
    elevated = is_elevated()
    if IS_WINDOWS:
        plat = "Windows"
        hint = (
            "Yönetici yetkisi olmadan sistem süreçleri sonlandırılamaz ve "
            "güvenlik duvarı kuralları eklenemez. "
        )
        if can_relaunch:
            hint += "'Yönetici olarak yeniden başlat' butonunu kullanın veya "
        if IS_FROZEN:
            hint += "PortManager kısayolunu yönetici olarak çalıştırın."
        else:
            hint += "yönetici terminalinde 'python run.py' çalıştırın."
    elif IS_MACOS:
        plat = "macOS"
        hint = "Tam bilgi için: sudo python3 run.py (psutil tüm süreç bilgisi için root ister)"
    else:
        plat = "Linux"
        hint = "Tam bilgi için: sudo python3 run.py"

    return {
        "platform": plat,
        "python": platform.python_version(),
        "hostname": platform.node(),
        "elevated": elevated,
        "firewall_tool": firewall_tool(),
        "hint": None if elevated else hint,
        "can_relaunch_elevated": IS_WINDOWS and can_relaunch,
    }


def relaunch_elevated(port: int) -> dict:
    """Windows'ta UAC istemiyle uygulamayı yönetici olarak yeniden başlatır."""
    if not IS_WINDOWS:
        return {
            "ok": False,
            "message": "Bu işlev yalnızca Windows'ta kullanılabilir. Terminalden sudo ile çalıştırın.",
        }
    if is_elevated():
        return {"ok": False, "message": "Uygulama zaten yönetici yetkisiyle çalışıyor."}

    arguments = ["--port", str(port), "--no-browser", "--wait-for-pid", str(os.getpid())]
    if IS_FROZEN:
        directory = Path(sys.executable).parent
    else:
        directory = Path(__file__).resolve().parent.parent
        arguments.insert(0, str(directory / "run.py"))

    executable = sys.executable.replace("'", "''")
    quoted_arguments = subprocess.list2cmdline(arguments).replace("'", "''")
    workdir = str(directory).replace("'", "''")
    ps_command = (
        f"Start-Process -FilePath '{executable}' -ArgumentList '{quoted_arguments}' "
        f"-WorkingDirectory '{workdir}' -Verb RunAs -ErrorAction Stop"
    )
    encoded_command = base64.b64encode(ps_command.encode("utf-16-le")).decode("ascii")
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-EncodedCommand", encoded_command],
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        return {"ok": False, "message": f"Yeniden başlatma başlatılamadı: {exc}"}
    if result.returncode != 0:
        return {"ok": False, "message": "Windows yönetici olarak başlatma isteğini tamamlayamadı."}
    return {"ok": True, "message": "Uygulama yönetici yetkisiyle yeniden başlatılıyor."}
