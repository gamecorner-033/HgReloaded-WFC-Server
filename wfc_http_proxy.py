"""HTTP port-80 router for self-hosted Nintendo WFC (HTTP/1.0 Content-Length safe)."""

import argparse
import base64
import email.utils
import http.client
import http.server
import logging
import os
import socket
import sys
import time
import urllib.parse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

CONNTEST_BODY = (
    b'<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" '
    b'"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">\n'
    b'<html>\n<head>\n<title>HTML Page</title>\n</head>\n'
    b'<body bgcolor="#FFFFFF">\nThis is test.html page\n</body>\n</html>\n'
)

HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "server",
    "date",
}

ATOMIC_SKIP_HEADERS = {
    "content-length",
    "connection",
    "transfer-encoding",
    "date",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "upgrade",
}

NAS_HOSTS = {
    "nas.nintendowifi.net",
    "naswii.nintendowifi.net",
    "nas.test.nintendowifi.net",
    "nas.dev.nintendowifi.net",
}


def get_log_path() -> str:
    log_dir = os.environ.get("WFC_LOG_DIR") or os.path.join(BASE_DIR, "logs")
    return os.path.join(log_dir, "wfc_http.log")


def setup_logger() -> logging.Logger:
    log_path = get_log_path()
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    logger = logging.getLogger("wfc_http")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        fmt = logging.Formatter("%(asctime)s [HTTP] %(message)s", "%Y-%m-%d %H:%M:%S")
        sh = logging.StreamHandler(sys.stdout)
        sh.setFormatter(fmt)
        fh = logging.FileHandler(log_path, encoding="utf-8")
        fh.setFormatter(fmt)
        logger.addHandler(sh)
        logger.addHandler(fh)
    return logger


def decode_ds_b64(val: str) -> str:
    s = val.strip().replace("*", "=")
    rem = len(s) % 4
    if rem:
        s += "=" * (4 - rem)
    try:
        return base64.b64decode(s).decode("utf-8", errors="replace")
    except Exception:
        return val


def parse_ds_form(raw: bytes, keys: tuple[str, ...]) -> dict[str, str]:
    result: dict[str, str] = {}
    try:
        parsed = urllib.parse.parse_qs(raw.decode("ascii", errors="replace"), keep_blank_values=True)
    except Exception:
        return result
    for k in keys:
        if k in parsed and parsed[k]:
            result[k] = decode_ds_b64(parsed[k][0])
    return result


def resolve_upstream_port(host: str) -> int | None:
    if host in NAS_HOSTS:
        return 9000
    if host in ("gamestats2.gs.nintendowifi.net", "gamestats.gs.nintendowifi.net"):
        return 9002
    if host.endswith(".sake.gs.nintendowifi.net") or host == "sake.gs.nintendowifi.net":
        return 8000
    if host == "dls1.nintendowifi.net":
        return 9003
    return None


class WfcHttpHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    logger: logging.Logger

    def setup(self) -> None:
        super().setup()
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

    def log_message(self, format: str, *args) -> None:
        # Suppress default stderr logging; we emit structured logs via self.logger.
        return

    def _clean_host(self) -> str:
        raw = self.headers.get("Host", "")
        return raw.split(":")[0].strip().lower()

    def _send_atomic_http10(
        self,
        status: int,
        reason: str,
        headers: list[tuple[str, str]],
        body: bytes,
        head_only: bool = False,
    ) -> int:
        lines = [f"HTTP/1.0 {status} {reason}\r\n".encode("ascii")]
        for k, v in headers:
            kl = k.lower()
            if kl in ATOMIC_SKIP_HEADERS or kl.startswith("proxy-"):
                continue
            lines.append(f"{k}: {v}\r\n".encode("latin-1", errors="replace"))
        lines.append(f"Date: {email.utils.formatdate(usegmt=True)}\r\n".encode("ascii"))
        lines.append(f"Content-Length: {len(body)}\r\n".encode("ascii"))
        lines.append(b"Connection: close\r\n\r\n")
        if not head_only:
            lines.append(body)

        raw = b"".join(lines)
        self.connection.sendall(raw)

        try:
            self.connection.shutdown(socket.SHUT_WR)
        except OSError:
            pass

        # Drain client's half-close briefly so TCP stacks do not send RST into melonDS libslirp.
        try:
            deadline = time.monotonic() + 0.25
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.connection.settimeout(remaining)
                chunk = self.connection.recv(1024)
                if not chunk:
                    break
        except (OSError, TimeoutError):
            pass

        self.close_connection = True
        return len(raw)

    def _send_conntest(self, head_only: bool = False) -> None:
        headers = [
            ("Server", "BigIP"),
            ("X-Organization", "Nintendo"),
            ("Content-Type", "text/html"),
        ]
        wire_bytes = self._send_atomic_http10(200, "OK", headers, CONNTEST_BODY, head_only=head_only)
        ua = self.headers.get("User-Agent", "<none>")
        self.logger.info(
            "%s %s host=%s path=%s ua=%r -> 200 (%d wire bytes conntest)",
            self.client_address[0],
            self.command,
            self._clean_host() or "<none>",
            self.path,
            ua,
            wire_bytes,
        )

    def _handle_request(self, head_only: bool = False) -> None:
        try:
            host = self._clean_host()
            req_len = int(self.headers.get("Content-Length", "0") or 0)
            req_body = self.rfile.read(req_len) if req_len > 0 else b""

            if host == "conntest.nintendowifi.net" or (
                self.command in ("GET", "HEAD") and self.path == "/" and resolve_upstream_port(host) is None
            ):
                self._send_conntest(head_only=head_only)
                return

            upstream_port = resolve_upstream_port(host)
            if upstream_port is None:
                msg = b"Not Found"
                self._send_atomic_http10(
                    404,
                    "Not Found",
                    [("Content-Type", "text/plain")],
                    msg,
                    head_only=head_only,
                )
                self.logger.warning(
                    "%s %s host=%s path=%s -> 404 (unknown host)",
                    self.client_address[0],
                    self.command,
                    host or "<none>",
                    self.path,
                )
                return

            fwd_headers = {}
            for k, v in self.headers.items():
                if k.lower() in HOP_BY_HOP:
                    continue
                fwd_headers[k] = v
            fwd_headers["X-Forwarded-For"] = self.client_address[0]
            if req_body:
                fwd_headers["Content-Length"] = str(len(req_body))

            conn = http.client.HTTPConnection("127.0.0.1", upstream_port, timeout=10)
            try:
                conn.request(self.command, self.path, body=req_body if req_len > 0 else None, headers=fwd_headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                status = resp.status
                reason = resp.reason
                resp_headers = resp.getheaders()
            except Exception as exc:
                err = f"Bad Gateway: {exc}".encode("utf-8", errors="replace")
                self._send_atomic_http10(
                    502,
                    "Bad Gateway",
                    [("Content-Type", "text/plain")],
                    err,
                    head_only=head_only,
                )
                self.logger.error(
                    "%s %s host=%s path=%s -> 502 (%s)",
                    self.client_address[0],
                    self.command,
                    host,
                    self.path,
                    exc,
                )
                return
            finally:
                conn.close()

            wire_bytes = self._send_atomic_http10(status, reason, resp_headers, resp_body, head_only=head_only)

            extra = ""
            if host in NAS_HOSTS and self.path.startswith("/ac"):
                req_info = parse_ds_form(req_body, ("action", "gamecd", "userid", "macadr"))
                resp_info = parse_ds_form(resp_body, ("returncd", "userid"))
                parts = [f"{k}={v}" for k, v in req_info.items()] + [f"resp.{k}={v}" for k, v in resp_info.items()]
                if parts:
                    extra = " [" + ", ".join(parts) + "]"

            self.logger.info(
                "%s %s host=%s path=%s -> %d (%d body / %d wire bytes)%s",
                self.client_address[0],
                self.command,
                host,
                self.path,
                status,
                len(resp_body),
                wire_bytes,
                extra,
            )
        except OSError as exc:
            self.logger.warning(
                "%s %s host=%s path=%s socket error: %s",
                self.client_address[0],
                self.command,
                self._clean_host() or "<none>",
                self.path,
                exc,
            )
            self.close_connection = True

    def do_GET(self) -> None:
        self._handle_request(head_only=False)

    def do_HEAD(self) -> None:
        self._handle_request(head_only=True)

    def do_POST(self) -> None:
        self._handle_request(head_only=False)


class ReusableThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    parser = argparse.ArgumentParser(description="WFC HTTP/1.0 Port-80 Router")
    parser.add_argument(
        "--bind-ip",
        default=os.environ.get("WFC_BIND_IP") or "0.0.0.0",
        help="TCP bind IPv4 (default: 0.0.0.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("WFC_HTTP_PORT") or 80),
        help="TCP listen port (default: 80)",
    )
    args = parser.parse_args()

    logger = setup_logger()
    WfcHttpHandler.logger = logger
    server = ReusableThreadingHTTPServer((args.bind_ip, args.port), WfcHttpHandler)
    logger.info("Listening on TCP %s:%d (HTTP/1.0 WFC router)", args.bind_ip, args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
