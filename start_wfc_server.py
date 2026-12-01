"""Unified launcher for the self-hosted HgReloaded Nintendo WFC Server."""

import argparse
import ipaddress
import os
import signal
import subprocess
import sys
import threading
import time

from wfc_dns_server import DEFAULT_FALLBACK_IP, _env_bool, _validate_ipv4, detect_lan_ip, detect_tailscale_ip

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DWC_DIR = os.path.join(BASE_DIR, "dwc_server")


def stream_pipe(name: str, pipe, log_fh) -> None:
    try:
        for raw in iter(pipe.readline, b""):
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            if not line:
                continue
            out = f"[{name}] {line}\n"
            try:
                sys.stdout.write(out)
                sys.stdout.flush()
            except OSError:
                pass
            if log_fh is not None:
                log_fh.write(out)
                log_fh.flush()
    except Exception:
        pass
    finally:
        try:
            pipe.close()
        except OSError:
            pass


def terminate_all(procs: list[tuple[str, subprocess.Popen, object]]) -> None:
    for name, proc, _ in procs:
        if proc.poll() is None:
            print(f"[LAUNCHER] Stopping {name} (PID {proc.pid})...")
            try:
                proc.terminate()
            except OSError:
                pass
    deadline = time.time() + 5.0
    for _, proc, _ in procs:
        if proc.poll() is None:
            remaining = max(0.1, deadline - time.time())
            try:
                proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except OSError:
                    pass
    for _, _, fh in procs:
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass


def main() -> int:
    parser = argparse.ArgumentParser(description="Start self-hosted HgReloaded WFC server")
    parser.add_argument(
        "--public-ip",
        default=os.environ.get("WFC_PUBLIC_IP") or None,
        help="Public IPv4 of your cloud VPS (enables hardened public mode)",
    )
    parser.add_argument(
        "--bind-ip",
        default=os.environ.get("WFC_BIND_IP") or None,
        help="Interface IPv4 to bind services on (defaults to 0.0.0.0 in public mode)",
    )
    parser.add_argument(
        "--dns-port",
        type=int,
        default=int(os.environ.get("WFC_DNS_PORT") or 53),
        help="UDP DNS listen port (default: 53)",
    )
    parser.add_argument(
        "--http-port",
        type=int,
        default=int(os.environ.get("WFC_HTTP_PORT") or 80),
        help="TCP HTTP listen port (default: 80)",
    )
    parser.add_argument(
        "--allow-recursion",
        action="store_true",
        default=_env_bool("WFC_ALLOW_RECURSION", default=False),
        help="Allow non-WFC upstream DNS forwarding in public mode (NOT recommended)",
    )
    parser.add_argument(
        "--rate-limit",
        type=float,
        default=float(os.environ.get("WFC_DNS_RATE_LIMIT") or 30.0),
        help="Per-source-IP DNS rate limit in qps (0 disables, default: 30)",
    )
    parser.add_argument("--ip", default=None, help="Override LAN IPv4 for DNS responses in local mode")
    parser.add_argument(
        "--data-dir",
        default=os.environ.get("WFC_DATA_DIR") or os.path.join(BASE_DIR, "data"),
        help="Directory for persistent SQLite databases (default: ./data)",
    )
    parser.add_argument(
        "--log-dir",
        default=os.environ.get("WFC_LOG_DIR") or os.path.join(BASE_DIR, "logs"),
        help="Directory for server log files (default: ./logs)",
    )
    args = parser.parse_args()

    try:
        public_ip = _validate_ipv4(args.public_ip, "--public-ip") if args.public_ip else None
        bind_ip = _validate_ipv4(args.bind_ip, "--bind-ip") if args.bind_ip else None
        lan_override = _validate_ipv4(args.ip, "--ip") if args.ip else None
    except ValueError as exc:
        print(f"[LAUNCHER] ERROR: {exc}", file=sys.stderr)
        return 1

    data_dir = os.path.abspath(args.data_dir)
    log_dir = os.path.abspath(args.log_dir)
    dwc_log_dir = os.path.abspath(os.environ.get("WFC_DWC_LOG_DIR") or os.path.join(log_dir, "dwc"))
    os.makedirs(data_dir, exist_ok=True)
    os.makedirs(log_dir, exist_ok=True)
    os.makedirs(dwc_log_dir, exist_ok=True)

    public_mode = public_ip is not None
    child_env = os.environ.copy()
    child_env["WFC_DATA_DIR"] = data_dir
    child_env["WFC_LOG_DIR"] = log_dir
    child_env["WFC_DWC_LOG_DIR"] = dwc_log_dir
    if public_ip:
        child_env["WFC_PUBLIC_IP"] = public_ip

    python_exe = sys.executable

    if public_mode:
        effective_bind = bind_ip or "0.0.0.0"
        pub_addr = ipaddress.IPv4Address(public_ip)
        dns_cmd = [
            python_exe,
            "-u",
            os.path.join(BASE_DIR, "wfc_dns_server.py"),
            "--public-ip",
            public_ip,
            "--bind-ip",
            effective_bind,
            "--port",
            str(args.dns_port),
            "--rate-limit",
            str(args.rate_limit),
        ]
        if args.allow_recursion:
            dns_cmd.append("--allow-recursion")
        client_dns = public_ip
    else:
        effective_bind = bind_ip or "0.0.0.0"
        lan_ip = lan_override or detect_lan_ip(DEFAULT_FALLBACK_IP)
        ts_ip = detect_tailscale_ip()
        dns_cmd = [
            python_exe,
            "-u",
            os.path.join(BASE_DIR, "wfc_dns_server.py"),
            "--ip",
            lan_ip,
            "--port",
            str(args.dns_port),
            "--rate-limit",
            str(args.rate_limit),
        ]
        if bind_ip:
            dns_cmd.extend(["--bind-ip", bind_ip])
        client_dns = lan_ip

    child_env.setdefault("WFC_RELAY_IP", client_dns)

    http_cmd = [
        python_exe,
        "-u",
        os.path.join(BASE_DIR, "wfc_http_proxy.py"),
        "--bind-ip",
        effective_bind,
        "--port",
        str(args.http_port),
    ]

    print("=" * 72)
    print(" Pokémon HeartGold Reloaded Custom Nintendo WFC Server")
    print("=" * 72)
    print(f" Python      : {sys.executable}")
    print(f" Data Dir    : {data_dir}")
    print(f" Log Dir     : {log_dir}")
    if public_mode:
        rec_mode = "ENABLED (WARNING)" if args.allow_recursion else "non-recursive DNS"
        print(f" Mode        : Public VPS ({rec_mode})")
        print(f" Public IPv4 : {public_ip}")
        print(f" Bind IPv4   : {effective_bind}")
        if pub_addr.is_private or pub_addr.is_loopback:
            print(" WARNING     : WFC_PUBLIC_IP is private/loopback — remote players cannot reach this IP!")
    else:
        print(" Mode        : Local LAN")
        print(f" LAN IPv4    : {lan_ip}")
        print(f" Tailscale   : {ts_ip or 'Not connected (optional)'}")
    print(f" Ports       : UDP {args.dns_port} (DNS), TCP {args.http_port} (HTTP/NAS), UDP 27900/27901,")
    print("               TCP 28910, 29900 (GPCM), 29901 (GPSP), 29920 (GameStats)")
    print("-" * 72)
    print(" Client Setup:")
    print(f"   * Primary DNS     : {client_dns}")
    print("   * Secondary DNS   : 1.1.1.1 or 8.8.8.8 (recommended in public mode)")
    print("   * ROM Required    : HeartGold Reloaded built via make")
    if not public_mode and os.name == "nt":
        print("   * Phone on Wi-Fi? : Run Allow-WFC-Firewall-Admin.bat once as Admin")
    print("=" * 72)
    sys.stdout.flush()

    master_log = open(os.path.join(log_dir, "master_server.log"), "a", encoding="utf-8")

    specs = [
        ("DWC", [python_exe, "-u", os.path.join(DWC_DIR, "master_server.py")], DWC_DIR, master_log),
        ("HTTP", http_cmd, BASE_DIR, None),
        ("DNS", dns_cmd, BASE_DIR, None),
    ]

    procs: list[tuple[str, subprocess.Popen, object]] = []
    stop_requested = threading.Event()

    def _handle_signal(signum, frame):
        stop_requested.set()

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    try:
        for name, cmd, cwd, log_fh in specs:
            proc = subprocess.Popen(
                cmd,
                cwd=cwd,
                env=child_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=0,
            )
            procs.append((name, proc, log_fh))
            threading.Thread(
                target=stream_pipe,
                args=(name, proc.stdout, log_fh),
                daemon=True,
            ).start()
            print(f"[LAUNCHER] Started {name} (PID {proc.pid})")
            sys.stdout.flush()

        while not stop_requested.is_set():
            for name, proc, _ in procs:
                rc = proc.poll()
                if rc is not None:
                    print(f"[LAUNCHER] ERROR: {name} exited unexpectedly with code {rc}!", file=sys.stderr)
                    return 1
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        terminate_all(procs)

    print("[LAUNCHER] All WFC services stopped cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
