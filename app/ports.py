"""psutil tabanlı port ve süreç envanteri.

Her satır: {protocol, family, local_ip, local_port, remote_ip, remote_port,
state, pid, process: {...}}
"""

import os
import socket

import psutil

from .system import IS_WINDOWS

_SELF_PID = os.getpid()

_process_cache: dict[int, dict] = {}


def _process_info(pid: int | None) -> dict | None:
    """PID için süreç bilgisi toplar; erişilemeyen alanlarda zarif düşüş sağlar."""
    if pid is None or pid < 0:
        return None
    if pid in _process_cache:
        return _process_cache[pid]

    info: dict = {
        "pid": pid,
        "name": None,
        "exe": None,
        "user": None,
        "cmdline": None,
        "denied": False,
        "kernel": False,
        "self": pid == _SELF_PID,
    }

    if pid == 0:
        info.update(name="System Idle Process", kernel=True)
    elif IS_WINDOWS and pid == 4:
        # http.sys vb. çekirdek dinleyicileri PID 4 (System) altında görünür
        info.update(name="System (Çekirdek — http.sys vb.)", kernel=True)
    else:
        try:
            proc = psutil.Process(pid)
            try:
                info["name"] = proc.name()
            except psutil.AccessDenied:
                info["denied"] = True
            except psutil.ZombieProcess:
                info["name"] = "<zombi süreç>"
            try:
                info["exe"] = proc.exe()
            except psutil.AccessDenied:
                info["denied"] = True
            except psutil.ZombieProcess:
                pass
            try:
                user = proc.username()
                info["user"] = user
            except psutil.AccessDenied:
                info["denied"] = True
            except psutil.ZombieProcess:
                pass
            try:
                cmdline = " ".join(proc.cmdline()).strip()
                info["cmdline"] = cmdline or None
            except (psutil.AccessDenied, psutil.ZombieProcess):
                pass
        except psutil.NoSuchProcess:
            info["name"] = "<süreç sonlanmış>"
        except Exception:  # noqa: BLE001 — tek süreç hatası tüm listeyi bozmasın
            info["denied"] = True

    _process_cache[pid] = info
    return info


def _addr_parts(addr) -> tuple[str | None, int | None]:
    if not addr:
        return None, None
    ip, port = addr
    return str(ip), int(port)


def _family_name(family) -> str:
    return "IPv6" if family == socket.AF_INET6 else "IPv4"


def list_connections(listening_only: bool = True) -> dict:
    """Tüm inet bağlantılarını toplar ve normalize edilmiş satır listesi döndürür."""
    rows: list[dict] = []
    notice: str | None = None

    try:
        conns = psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        # macOS: root olmadan tüm bağlantılar okunamaz
        return {
            "rows": [],
            "notice": "Tüm bağlantıları görmek için uygulamayı root/yönetici yetkisiyle çalıştırın.",
        }
    except Exception as exc:  # noqa: BLE001
        return {"rows": [], "notice": f"Bağlantılar okunamadı: {exc}"}

    for conn in conns:
        if conn.pid == _SELF_PID:
            # Sunucunun kendi soketlerini listeleme (kendi kendini kill etmesin diye de korunur)
            continue

        protocol = "UDP" if conn.type == socket.SOCK_DGRAM else "TCP"
        local_ip, local_port = _addr_parts(conn.laddr)
        remote_ip, remote_port = _addr_parts(conn.raddr)

        state = conn.status or ""
        if protocol == "UDP":
            state = "" if not remote_ip else "CONNECTED"

        if listening_only:
            is_listen = (protocol == "TCP" and state == "LISTEN") or (protocol == "UDP" and not remote_ip)
            if not is_listen:
                continue

        proc = _process_info(conn.pid)
        rows.append(
            {
                "protocol": protocol,
                "family": _family_name(conn.family),
                "local_ip": local_ip,
                "local_port": local_port,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "state": state or ("UDP" if protocol == "UDP" else "BİLİNMİYOR"),
                "pid": conn.pid,
                "process": proc,
            }
        )

    if not rows and notice is None:
        notice = None

    # Dinleyicileri en üstte, port sırasına göre tutarlı sırala
    rows.sort(
        key=lambda r: (
            0 if (r["protocol"] == "TCP" and r["state"] == "LISTEN") or r["protocol"] == "UDP" else 1,
            r["protocol"],
            r["local_port"] or 0,
            r["remote_ip"] or "",
        )
    )
    return {"rows": rows, "notice": notice}
