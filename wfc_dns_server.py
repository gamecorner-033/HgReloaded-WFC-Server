"""Custom UDP DNS server for self-hosted Nintendo WFC (Pokémon HeartGold Reloaded)."""

import argparse
import concurrent.futures
import ipaddress
import logging
import os
import socket
import struct
import subprocess
import sys
import threading
import time

DEFAULT_FALLBACK_IP = "127.0.0.1"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INTERCEPT_SUFFIXES = (
    "nintendowifi.net",
    "gamespy.com",
    "wiimmfi.de",
    "nintendo.net",
)
UPSTREAM_DNS = [("1.1.1.1", 53), ("8.8.8.8", 53)]


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _validate_ipv4(value: str, label: str) -> str:
    try:
        return str(ipaddress.IPv4Address(value.strip()))
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"Invalid {label} IPv4 address {value!r}: {exc}") from exc


def get_log_path() -> str:
    log_dir = os.environ.get("WFC_LOG_DIR") or os.path.join(BASE_DIR, "logs")
    return os.path.join(log_dir, "wfc_dns.log")


def setup_logger() -> logging.Logger:
    log_path = get_log_path()
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    logger = logging.getLogger("wfc_dns")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        fmt = logging.Formatter("%(asctime)s [DNS] %(message)s", "%Y-%m-%d %H:%M:%S")
        sh = logging.StreamHandler(sys.stdout)
        sh.setFormatter(fmt)
        fh = logging.FileHandler(log_path, encoding="utf-8")
        fh.setFormatter(fmt)
        logger.addHandler(sh)
        logger.addHandler(fh)
    return logger


def detect_lan_ip(fallback: str = DEFAULT_FALLBACK_IP) -> str:
    """Detect primary non-loopback, non-Tailscale LAN IPv4 address."""
    cgnat = ipaddress.IPv4Network("100.64.0.0/10")
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        addr = ipaddress.IPv4Address(ip)
        if not addr.is_loopback and not addr.is_link_local and addr not in cgnat:
            return ip
    except OSError:
        pass

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            addr = ipaddress.IPv4Address(ip)
            if addr.is_private and not addr.is_loopback and not addr.is_link_local and addr not in cgnat:
                return ip
    except OSError:
        pass
    return fallback


def detect_tailscale_ip() -> str | None:
    """Return active Tailscale IPv4 if connected, else None."""
    cgnat = ipaddress.IPv4Network("100.64.0.0/10")
    try:
        out = subprocess.check_output(
            ["tailscale", "ip", "-4"],
            stderr=subprocess.DEVNULL,
            timeout=1.5,
            text=True,
        ).strip()
        if out:
            line = out.splitlines()[0].strip()
            addr = ipaddress.IPv4Address(line)
            if addr in cgnat:
                return line
    except Exception:
        pass

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ipaddress.IPv4Address(ip) in cgnat:
                return ip
    except OSError:
        pass
    return None


class IpRateLimiter:
    """Thread-safe per-source-IP token-bucket rate limiter."""

    def __init__(self, rate_per_sec: float = 30.0, burst: float = 60.0, max_entries: int = 4096):
        self.rate = max(0.0, float(rate_per_sec))
        self.burst = max(1.0, float(burst))
        self.max_entries = max_entries
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, ip: str) -> bool:
        if self.rate <= 0.0:
            return True
        now = time.monotonic()
        with self._lock:
            if len(self._buckets) > self.max_entries:
                cutoff = now - 60.0
                self._buckets = {k: v for k, v in self._buckets.items() if v[1] >= cutoff}
                if len(self._buckets) > self.max_entries:
                    oldest = sorted(self._buckets.items(), key=lambda kv: kv[1][1])
                    keep = max(1, self.max_entries // 2)
                    self._buckets = dict(oldest[-keep:])

            tokens, last = self._buckets.get(ip, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            if tokens < 1.0:
                self._buckets[ip] = (tokens, now)
                return False
            self._buckets[ip] = (tokens - 1.0, now)
            return True


def parse_qname(packet: bytes, offset: int = 12) -> tuple[str, int] | None:
    labels = []
    pos = offset
    length = len(packet)
    seen = set()
    jumped = False
    end_pos = offset

    while pos < length:
        if pos in seen:
            return None
        seen.add(pos)
        ln = packet[pos]
        if ln == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (ln & 0xC0) == 0xC0:
            if pos + 1 >= length:
                return None
            ptr = ((ln & 0x3F) << 8) | packet[pos + 1]
            if not jumped:
                end_pos = pos + 2
            pos = ptr
            jumped = True
            continue
        if ln > 63 or pos + 1 + ln > length:
            return None
        labels.append(packet[pos + 1 : pos + 1 + ln].decode("ascii", errors="replace"))
        pos += 1 + ln
    else:
        return None

    return ".".join(labels).lower(), end_pos


def matches_wfc_domain(qname: str) -> bool:
    q = qname.rstrip(".").lower()
    return any(q == s or q.endswith("." + s) for s in INTERCEPT_SUFFIXES)


def build_dns_response(
    request: bytes,
    qend: int,
    qtype: int,
    target_ip: str | None,
    *,
    allow_recursion: bool = False,
) -> bytes:
    txid, req_flags = struct.unpack_from(">HH", request, 0)
    rd = req_flags & 0x0100
    ra = 0x0080 if allow_recursion else 0x0000
    # QR=1 (0x8000), AA=1 (0x0400), RA=0|0x0080, rcode=0
    resp_flags = 0x8400 | ra | rd
    question = request[12 : qend + 4]

    if target_ip is not None and (qtype == 1 or (qtype == 255 and allow_recursion)):
        header = struct.pack(">HHHHHH", txid, resp_flags, 1, 1, 0, 0)
        rdata = socket.inet_aton(target_ip)
        # Name pointer 0xC00C, TYPE A (1), CLASS IN (1), TTL 60, RDLEN 4
        answer = struct.pack(">HHHIH", 0xC00C, 1, 1, 60, 4) + rdata
        return header + question + answer

    # NOERROR with 0 answers (e.g. AAAA or HTTPS queries on intercepted domains)
    header = struct.pack(">HHHHHH", txid, resp_flags, 1, 0, 0, 0)
    return header + question


def build_dns_refused(request: bytes, qend: int) -> bytes:
    """Return RCODE=5 (REFUSED) with RA=0 and 0 answers (response size <= query size)."""
    txid, req_flags = struct.unpack_from(">HH", request, 0)
    rd = req_flags & 0x0100
    resp_flags = 0x8005 | rd
    question = request[12 : qend + 4]
    header = struct.pack(">HHHHHH", txid, resp_flags, 1, 0, 0, 0)
    return header + question


def forward_upstream(sock: socket.socket, request: bytes, client_addr: tuple[str, int], logger: logging.Logger) -> None:
    for upstream in UPSTREAM_DNS:
        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        up.settimeout(2.0)
        try:
            up.sendto(request, upstream)
            resp, _ = up.recvfrom(4096)
            sock.sendto(resp, client_addr)
            return
        except OSError:
            continue
        finally:
            up.close()
    logger.debug("Upstream DNS timeout for query from %s:%d", *client_addr)


def serve_socket(
    sock: socket.socket,
    bind_ip: str,
    target_ip: str,
    allow_recursion: bool,
    limiter: IpRateLimiter,
    executor: concurrent.futures.ThreadPoolExecutor,
    logger: logging.Logger,
    stop_event: threading.Event,
) -> None:
    sock.settimeout(1.0)
    while not stop_event.is_set():
        try:
            data, client_addr = sock.recvfrom(4096)
        except socket.timeout:
            continue
        except OSError:
            if stop_event.is_set():
                break
            continue

        if not limiter.allow(client_addr[0]):
            continue

        if len(data) < 12:
            continue

        _, req_flags, qdcount, _, _, _ = struct.unpack_from(">HHHHHH", data, 0)
        if (req_flags & 0x8000) != 0 or qdcount != 1:
            continue

        parsed = parse_qname(data, 12)
        if parsed is None or parsed[1] + 4 > len(data):
            continue

        qname, qend = parsed
        qtype, qclass = struct.unpack_from(">HH", data, qend)

        if qclass == 1 and matches_wfc_domain(qname):
            if qtype == 255 and not allow_recursion:
                resp = build_dns_refused(data, qend)
                sock.sendto(resp, client_addr)
                logger.debug("%s (listener %s) -> %s (ANY) -> REFUSED", client_addr[0], bind_ip, qname)
            elif qtype == 1 or (qtype == 255 and allow_recursion):
                resp = build_dns_response(data, qend, qtype, target_ip, allow_recursion=allow_recursion)
                sock.sendto(resp, client_addr)
                logger.info(
                    "%s (listener %s) -> %s -> %s",
                    client_addr[0],
                    bind_ip,
                    qname,
                    target_ip,
                )
            else:
                resp = build_dns_response(data, qend, qtype, None, allow_recursion=allow_recursion)
                sock.sendto(resp, client_addr)
                logger.info(
                    "%s (listener %s) -> %s (type=%d) -> NOERROR/empty",
                    client_addr[0],
                    bind_ip,
                    qname,
                    qtype,
                )
        elif allow_recursion:
            executor.submit(forward_upstream, sock, data, client_addr, logger)
        else:
            resp = build_dns_refused(data, qend)
            sock.sendto(resp, client_addr)
            logger.debug("%s (listener %s) -> %s (type=%d) -> REFUSED (non-WFC)", client_addr[0], bind_ip, qname, qtype)


def main() -> int:
    parser = argparse.ArgumentParser(description="Custom WFC DNS Server")
    parser.add_argument(
        "--public-ip",
        default=os.environ.get("WFC_PUBLIC_IP") or None,
        help="Public IPv4 returned for WFC queries in VPS/public mode (disables recursion by default)",
    )
    parser.add_argument(
        "--bind-ip",
        default=os.environ.get("WFC_BIND_IP") or None,
        help="Explicit UDP bind IPv4 (defaults to 0.0.0.0 when --public-ip is set, else auto LAN IP)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("WFC_DNS_PORT") or 53),
        help="UDP port to listen on (default: 53)",
    )
    parser.add_argument("--ip", default=None, help="Override LAN IPv4 returned for WFC queries in local mode")
    parser.add_argument(
        "--allow-recursion",
        action="store_true",
        default=_env_bool("WFC_ALLOW_RECURSION", default=False),
        help="Forward non-WFC DNS queries to upstream resolvers (unsafe on public internet)",
    )
    parser.add_argument(
        "--rate-limit",
        type=float,
        default=float(os.environ.get("WFC_DNS_RATE_LIMIT") or 30.0),
        help="Per-source-IP DNS query rate limit in qps (0 disables, default: 30)",
    )
    args = parser.parse_args()

    logger = setup_logger()

    try:
        public_ip = _validate_ipv4(args.public_ip, "--public-ip") if args.public_ip else None
        bind_ip = _validate_ipv4(args.bind_ip, "--bind-ip") if args.bind_ip else None
        lan_override = _validate_ipv4(args.ip, "--ip") if args.ip else None
    except ValueError as exc:
        logger.error("%s", exc)
        return 1

    if public_ip is not None:
        allow_recursion = bool(args.allow_recursion)
        listen_ip = bind_ip or "0.0.0.0"
        listeners: list[tuple[str, str]] = [(listen_ip, public_ip)]
        if allow_recursion:
            logger.warning("SECURITY WARNING: --allow-recursion is enabled alongside --public-ip!")
    else:
        allow_recursion = _env_bool("WFC_ALLOW_RECURSION", default=True)
        lan_ip = lan_override or detect_lan_ip(DEFAULT_FALLBACK_IP)
        tailscale_ip = detect_tailscale_ip()
        if bind_ip is not None:
            listeners = [(bind_ip, lan_override or (bind_ip if bind_ip != "0.0.0.0" else lan_ip))]
        else:
            # Bind explicit IPs so Windows SharedAccess on 0.0.0.0:53 doesn't conflict.
            listeners = [(lan_ip, lan_ip)]
            if lan_ip != "127.0.0.1":
                listeners.append(("127.0.0.1", lan_ip))
            if tailscale_ip and tailscale_ip not in (lan_ip, "127.0.0.1"):
                listeners.append((tailscale_ip, tailscale_ip))

    required_binds = {listeners[0][0]}
    if public_ip is None and bind_ip is None:
        required_binds.add("127.0.0.1")

    bound: list[tuple[socket.socket, str, str]] = []
    for lip, target_ip in listeners:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind((lip, args.port))
            bound.append((s, lip, target_ip))
            logger.info(
                "Listening on UDP %s:%d (WFC -> %s, recursion=%s, rate_limit=%.1f qps)",
                lip,
                args.port,
                target_ip,
                "on" if allow_recursion else "off/REFUSED",
                args.rate_limit,
            )
        except OSError as exc:
            s.close()
            if lip in required_binds:
                logger.error("Failed to bind required UDP %s:%d: %s", lip, args.port, exc)
                for bs, _, _ in bound:
                    bs.close()
                return 1
            logger.warning("Skipping optional UDP %s:%d: %s", lip, args.port, exc)

    limiter = IpRateLimiter(rate_per_sec=args.rate_limit, burst=max(2.0, args.rate_limit * 2.0))
    stop_event = threading.Event()
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=16)
    for sock, lip, target_ip in bound:
        threading.Thread(
            target=serve_socket,
            args=(sock, lip, target_ip, allow_recursion, limiter, executor, logger, stop_event),
            daemon=True,
        ).start()

    try:
        while not stop_event.is_set():
            stop_event.wait(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        for bs, _, _ in bound:
            bs.close()
        executor.shutdown(wait=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
