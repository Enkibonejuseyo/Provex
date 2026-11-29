"""Serve saved Provex results on the loopback interface."""
from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit
from urllib.request import urlopen
import webbrowser

from provex.common.cli_help import ArgumentParser
from .data import load_dashboard, load_live_progress


ASSETS = Path(__file__).with_name("assets")


class DashboardSnapshot:
    """Serve the last complete view while refreshing changed results off-thread."""

    def __init__(self, root: Path, loader=None, cache_path: Path | None = None):
        self.root = root
        self.loader = loader or load_dashboard
        self.cache_path = cache_path
        self.data = self._load_cache() if cache_path is not None else None
        self.updated = 0.0 if self.data is not None else time.monotonic()
        if self.data is None:
            self.data = self.loader(root)
            self.updated = time.monotonic()
            self._save_cache(self.data)
        self.refreshing = False
        self.lock = threading.Lock()

    def _load_cache(self):
        try:
            saved = json.loads(self.cache_path.read_text(encoding="utf-8"))
            if saved.get("root") == str(self.root) and isinstance(saved.get("data", {}).get("apps"), list):
                return saved["data"]
        except (OSError, ValueError, AttributeError):
            pass
        return None

    def _save_cache(self, data):
        if self.cache_path is None:
            return
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=self.cache_path.parent,
                                             prefix=".view-", delete=False) as stream:
                json.dump({"root": str(self.root), "data": data}, stream, ensure_ascii=False)
            Path(stream.name).replace(self.cache_path)
        except OSError as error:
            print(f"Provex 웹뷰 캐시 저장 실패: {error}", file=sys.stderr)

    def get(self):
        with self.lock:
            if not self.refreshing and time.monotonic() - self.updated >= 30:
                self.refreshing = True
                threading.Thread(target=self._refresh, daemon=True).start()
            return self.data

    def _refresh(self):
        try:
            updated = self.loader(self.root)
            self._save_cache(updated)
        except Exception as error:
            print(f"Provex 웹뷰 갱신 실패: {error}", file=sys.stderr)
        else:
            with self.lock:
                self.data = updated
        finally:
            with self.lock:
                self.updated = time.monotonic()
                self.refreshing = False


def make_handler(root: Path, snapshot: DashboardSnapshot | None = None):
    dashboard = snapshot.get if snapshot is not None else lambda: load_dashboard(root)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hosts = self.headers.get_all("Host", [])
            port = self.server.server_port
            allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
            if port == 80:
                allowed_hosts.update(("127.0.0.1", "localhost"))
            if len(hosts) != 1 or hosts[0].lower() not in allowed_hosts:
                self.send_error(400, "Invalid Host header")
                return
            route = urlsplit(self.path)
            if route.path == "/api/overview":
                data = dashboard()
                self._send(json.dumps({"summary": data["summary"], "warnings": data["warnings"],
                                       "apps": [{k: v for k, v in app.items()
                                                 if k not in ("providers", "scenarios", "results")}
                                                for app in data["apps"]]}, ensure_ascii=False).encode(),
                           "application/json; charset=utf-8")
            elif route.path == "/api/progress":
                self._send(json.dumps(load_live_progress(root), ensure_ascii=False).encode(),
                           "application/json; charset=utf-8")
            elif route.path == "/api/target":
                target_id = parse_qs(route.query).get("id", [""])[0]
                app = next((item for item in dashboard()["apps"]
                            if item["id"] == target_id), None)
                if app is None:
                    self.send_error(404, "Target not found")
                else:
                    self._send(json.dumps(app, ensure_ascii=False).encode(),
                               "application/json; charset=utf-8")
            elif route.path in ("/", "/targets"):
                self._send((ASSETS / "index.html").read_bytes(), "text/html; charset=utf-8")
            elif route.path in ("/assets/style.css", "/assets/app.js"):
                name = route.path.rsplit("/", 1)[-1]
                self._send((ASSETS / name).read_bytes(),
                           "text/css; charset=utf-8" if name.endswith(".css") else
                           "text/javascript; charset=utf-8")
            else:
                self.send_error(404, "Not found")

        def _send(self, body: bytes, kind: str):
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            pass

    return Handler


def main(argv=None):
    parser = ArgumentParser(prog="provex view",
                                     description="저장된 Provex 결과를 로컬 웹에서 보기")
    parser.add_argument("--root", type=Path, default=Path("output"),
                        help="output 디렉터리 또는 앱별 JSON이 있는 디렉터리")
    parser.add_argument("--port", type=int, default=47146, help="로컬 웹 서버 포트 (기본 %(default)s)")
    parser.add_argument("-d", "--detach", action="store_true", help="서버를 백그라운드로 시작")
    parser.add_argument("--stop", action="store_true", help="-d로 시작한 서버 종료")
    parser.add_argument("--no-browser", action="store_true", help="브라우저 자동 열기 생략")
    args = parser.parse_args(argv)
    if args.detach and args.stop:
        parser.error("-d와 --stop은 함께 사용할 수 없습니다")
    if not 0 <= args.port <= 65535:
        parser.error("port는 0부터 65535까지여야 합니다")
    state = Path(os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local" / "state"))) / "provex"
    if args.stop:
        pid_path = state / f"view-{args.port}.pid"
        try:
            entry = json.loads(pid_path.read_text(encoding="utf-8"))
            if not isinstance(entry, dict) or type(entry.get("pid")) is not int or not isinstance(entry.get("root"), str):
                raise ValueError("PID 기록 형식이 잘못됐습니다")
            pid = entry["pid"]
            if pid <= 0:
                raise ValueError("PID 기록 형식이 잘못됐습니다")
            command = subprocess.run(["ps", "-ww", "-p", str(pid), "-o", "command="],
                                     capture_output=True, text=True, check=False)
            expected = f"-m provex.cli view --root {entry['root']} --port {args.port} --no-browser"
            if command.returncode or expected not in command.stdout:
                raise ValueError("기록된 PID에서 Provex 웹뷰 서버를 찾을 수 없습니다")
            os.kill(pid, signal.SIGTERM)
            pid_path.unlink()
        except (OSError, ValueError) as error:
            parser.exit(1, f"웹뷰를 종료할 수 없습니다: {error}\n")
        print(f"Provex 웹뷰 종료: PID {pid}")
        return 0
    if not args.root.is_dir():
        parser.error(f"결과 디렉터리를 찾을 수 없습니다: {args.root}")
    root = args.root.resolve()
    if args.detach:
        try:
            with socket.socket() as probe:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.bind(("127.0.0.1", args.port))
                port = probe.getsockname()[1]
            state.mkdir(parents=True, exist_ok=True)
            log_path = state / f"view-{port}.log"
            with log_path.open("wb") as log:
                process = subprocess.Popen([sys.executable, "-m", "provex.cli", "view",
                                            "--root", str(root), "--port", str(port), "--no-browser"],
                                           stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                           start_new_session=True)
            url = f"http://127.0.0.1:{port}/"
            for _ in range(50):
                if process.poll() is not None:
                    raise OSError(f"서버가 종료됐습니다. 로그: {log_path}")
                try:
                    with urlopen(url, timeout=0.5):
                        if process.poll() is None:
                            break
                except OSError:
                    time.sleep(0.1)
            else:
                process.terminate()
                raise OSError(f"서버 시작 시간을 초과했습니다. 로그: {log_path}")
            try:
                (state / f"view-{port}.pid").write_text(json.dumps({"pid": process.pid, "root": str(root)}),
                                                         encoding="utf-8")
            except OSError:
                process.terminate()
                raise
            print(f"Provex 웹뷰: {url} (PID {process.pid})", flush=True)
            if not args.no_browser:
                webbrowser.open(url)
            return 0
        except OSError as error:
            parser.exit(1, f"웹뷰를 시작할 수 없습니다: {error}\n")
    try:
        cache_root = Path(os.environ.get("XDG_CACHE_HOME", str(Path.home() / ".cache"))) / "provex"
        cache_path = cache_root / ("view-" + hashlib.sha256(str(root).encode()).hexdigest()[:16] + ".json")
        snapshot = DashboardSnapshot(root, cache_path=cache_path)
        with ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(root, snapshot)) as server:
            url = f"http://127.0.0.1:{server.server_port}/"
            print(f"Provex 웹뷰: {url}", flush=True)
            if not args.no_browser:
                webbrowser.open(url)
            server.serve_forever()
    except KeyboardInterrupt:
        return 0
    except OSError as error:
        parser.exit(1, f"웹뷰를 시작할 수 없습니다: {error}\n")
    return 0
