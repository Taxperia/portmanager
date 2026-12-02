"""FastAPI uygulaması: API rotaları + statik dashboard servisi.

Sunucu yalnızca 127.0.0.1'e bağlanır (run.py) — eylem API'leri ağa açılmaz.
"""

from pathlib import Path

from fastapi import BackgroundTasks, FastAPI, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .actions import block_port, kill_process, unblock_port
from .analyzer import analyze_rows
from .ports import list_connections
from .system import relaunch_elevated, system_info

_STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

app = FastAPI(
    title="PortManager",
    description="Açık port envanteri, işlem yönetimi ve güvenlik analizi",
    version="1.0.0",
)


@app.middleware("http")
async def restrict_browser_actions(request: Request, call_next):
    origin = request.headers.get("origin")
    if request.method == "POST" and origin is not None:
        own_origin = f"{request.url.scheme}://{request.url.netloc}"
        if origin != own_origin:
            return JSONResponse({"detail": "İstek PortManager adresinden gelmelidir."}, status_code=403)
    return await call_next(request)


app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])


class KillRequest(BaseModel):
    pid: int = Field(..., description="Sonlandırılacak süreç PID")


class BlockRequest(BaseModel):
    port: int = Field(..., ge=1, le=65535, description="Engellenecek port")
    protocol: str = Field("TCP", description="TCP | UDP | BOTH")
    direction: str = Field("in", description="in (gelen) | out (giden)")


@app.get("/api/system")
def get_system(request: Request):
    """Platform, yetki ve firewall aracı bilgisi."""
    return system_info(can_relaunch=hasattr(request.app.state, "request_shutdown"))


@app.post("/api/relaunch-elevated")
async def post_relaunch(request: Request, background_tasks: BackgroundTasks):
    """Windows'ta UAC ile yönetici olarak yeniden başlatma isteği."""
    state = request.app.state
    shutdown = getattr(state, "request_shutdown", None)
    address = request.scope.get("server")
    if shutdown is None or address is None:
        return {"ok": False, "message": "Yeniden başlatmak için uygulamayı 'python run.py' ile çalıştırın."}
    if getattr(state, "restart_pending", False):
        return {"ok": False, "message": "Bir yeniden başlatma isteği zaten işleniyor."}

    state.restart_pending = True
    accepted = False
    try:
        result = await run_in_threadpool(relaunch_elevated, address[1])
        accepted = result["ok"]
        if accepted:
            background_tasks.add_task(shutdown)
        return result
    finally:
        if not accepted:
            state.restart_pending = False


@app.get("/api/connections")
def get_connections(listening_only: bool = Query(True, description="Yalnızca dinleyici portlar")):
    """Port/bağlantı envanteri + güvenlik analizi + özet."""
    data = list_connections(listening_only=listening_only)
    analyzed = analyze_rows(data["rows"])
    analyzed["notice"] = data.get("notice")
    return analyzed


@app.post("/api/kill")
def post_kill(req: KillRequest):
    """Portu kullanan süreci sonlandırır."""
    return kill_process(req.pid)


@app.post("/api/block")
def post_block(req: BlockRequest):
    """Port için güvenlik duvarı engelleme kuralı ekler."""
    if req.protocol not in ("TCP", "UDP", "BOTH"):
        return {"ok": False, "message": "protocol TCP, UDP veya BOTH olmalı."}
    if req.direction not in ("in", "out"):
        return {"ok": False, "message": "direction 'in' veya 'out' olmalı."}
    return block_port(req.port, req.protocol, req.direction)


@app.post("/api/unblock")
def post_unblock(req: BlockRequest):
    """Engelleme kuralını kaldırır."""
    if req.protocol not in ("TCP", "UDP", "BOTH"):
        return {"ok": False, "message": "protocol TCP, UDP veya BOTH olmalı."}
    if req.direction not in ("in", "out"):
        return {"ok": False, "message": "direction 'in' veya 'out' olmalı."}
    return unblock_port(req.port, req.protocol, req.direction)


@app.get("/api/firewall/rules")
def get_firewall_rules():
    """PortManager tarafından yönetilen engelleme kuralları."""
    from .firewall import list_rules

    return list_rules()


# --- Statik dashboard (API rotalarından SONRA monte edilir) ------------------

app.mount("/", StaticFiles(directory=str(_STATIC_DIR), html=True), name="static")
