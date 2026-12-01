"""Eylem orkestrasyonu: süreç sonlandırma + güvenlik duvarı eylemleri."""

import psutil

from .firewall import block_port, unblock_port  # noqa: F401 — API'den re-export
from .system import IS_WINDOWS


def kill_process(pid: int) -> dict:
    """PID'e sahip süreci sonlandırır; dirençli süreçte kill() ile yükseltir."""
    if not isinstance(pid, int) or pid <= 0:
        return {"ok": False, "message": "Geçersiz PID."}

    if pid == psutil.Process().pid:
        return {"ok": False, "message": "PortManager'ın kendi süreci sonlandırılamaz."}

    # Windows çekirdek süreci (PID 4, http.sys vb.) sonlandırılamaz
    if IS_WINDOWS and pid in (0, 4):
        return {
            "ok": False,
            "code": "KERNEL_PROCESS",
            "message": "Bu PID Windows çekirdeğine (System) aittir ve sonlandırılamaz. "
            "Bu portu dinleyen sistem servisi (örn. http.sys) gerekiyorsa hizmet üzerinden yönetilmelidir.",
        }

    try:
        proc = psutil.Process(pid)
    except psutil.NoSuchProcess:
        return {"ok": False, "message": f"PID {pid} bulunamadı — süreç zaten sonlanmış olabilir."}
    except psutil.AccessDenied:
        return {
            "ok": False,
            "code": "ACCESS_DENIED",
            "message": f"PID {pid} bilgisine erişilemedi — yönetici/root yetkisi gerekli.",
        }

    try:
        name = proc.name()
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        name = f"PID {pid}"

    try:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except psutil.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
        return {"ok": True, "pid": pid, "name": name, "message": f"{name} (PID {pid}) sonlandırıldı."}
    except psutil.AccessDenied:
        return {
            "ok": False,
            "code": "ACCESS_DENIED",
            "message": f"{name} (PID {pid}) sonlandırma yetkisi yok — uygulamayı yönetici/root olarak çalıştırın.",
        }
    except psutil.NoSuchProcess:
        return {"ok": True, "pid": pid, "name": name, "message": f"{name} (PID {pid}) bu arada kendiliğinden sonlanmış."}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "message": f"Sonlandırma başarısız: {exc}"}
