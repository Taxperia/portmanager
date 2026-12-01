"""PortManager giriş noktası.

Sunucu yalnızca 127.0.0.1 üzerinde dinler; kill/block API'si ağa açılmaz.

Kullanım:
    python run.py                # tarayıcıyı otomatik açar
    python run.py --no-browser   # tarayıcıyı açmaz
    python run.py --port 9000    # farklı port
"""

import argparse
import threading
import webbrowser

import psutil
import uvicorn

from app.main import app


def main() -> None:
    parser = argparse.ArgumentParser(description="PortManager web dashboard")
    parser.add_argument("--port", type=int, default=8777, help="dinlenecek port (varsayılan 8777)")
    parser.add_argument("--no-browser", action="store_true", help="tarayıcıyı otomatik açma")
    parser.add_argument("--wait-for-pid", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.wait_for_pid is not None:
        if args.wait_for_pid <= 0:
            parser.error("Geçersiz süreç kimliği.")
        try:
            psutil.Process(args.wait_for_pid).wait(timeout=30)
        except psutil.NoSuchProcess:
            pass
        except (psutil.AccessDenied, psutil.TimeoutExpired):
            parser.exit(1, "Önceki PortManager sürecinin kapanması beklenirken hata oluştu.\n")

    url = f"http://127.0.0.1:{args.port}"
    if not args.no_browser:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=args.port, log_level="info"))

    async def request_shutdown() -> None:
        server.should_exit = True

    app.state.request_shutdown = request_shutdown
    server.run()


if __name__ == "__main__":
    main()
