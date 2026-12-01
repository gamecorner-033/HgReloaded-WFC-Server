"""End-to-end verification suite for the self-hosted HgReloaded WFC Server."""

import argparse
import base64
import hashlib
import http.client
import os
import socket
import struct
import sys
import time
import urllib.parse


def b64ds_encode(s: str) -> str:
    return base64.b64encode(s.encode("ascii")).decode("ascii").replace("=", "*")


def b64ds_decode(s: str) -> str:
    s = s.replace("*", "=")
    rem = len(s) % 4
    if rem:
        s += "=" * (4 - rem)
    return base64.b64decode(s).decode("utf-8", errors="replace")


def parse_ds_kv(raw: bytes) -> dict[str, str]:
    parsed = urllib.parse.parse_qs(raw.decode("ascii"), keep_blank_values=True)
    return {k: b64ds_decode(v[0]) for k, v in parsed.items() if v}


def parse_gamespy_kv(msg: str) -> dict[str, str]:
    parts = msg.split("\\")
    if parts and parts[0] == "":
        parts = parts[1:]
    out = {}
    i = 0
    while i + 1 < len(parts):
        k, v = parts[i], parts[i + 1]
        if k == "final":
            break
        out[k] = v
        i += 2
    return out


def split_gamespy_stream(buf: str) -> tuple[list[dict[str, str]], str]:
    """Split a TCP buffer into complete \\final\\-terminated GameSpy messages."""
    msgs: list[dict[str, str]] = []
    marker = "\\final\\"
    while marker in buf:
        idx = buf.index(marker)
        chunk = buf[: idx + len(marker)]
        buf = buf[idx + len(marker) :]
        if chunk:
            msgs.append(parse_gamespy_kv(chunk))
    return msgs, buf


class GpcmTestClient:
    """Minimal GPCM TCP client for E2E handshake and live buddy-message assertions."""

    def __init__(self, host: str, http_port: int, gsbrcd: str, devname: str, macadr: str = "0009bf112233"):
        acct_resp = nas_post(
            host,
            http_port,
            {
                "action": "acctcreate",
                "gamecd": gsbrcd[:4],
                "makercd": "01",
                "macadr": macadr,
                "bssid": "0009bf000001",
                "devname": devname,
                "lang": "01",
                "sdkver": "004000",
            },
        )
        assert acct_resp.get("returncd") == "002" and acct_resp.get("userid"), f"acctcreate failed: {acct_resp}"
        self.userid = acct_resp["userid"]

        login_resp = nas_post(
            host,
            http_port,
            {
                "action": "login",
                "userid": self.userid,
                "gsbrcd": gsbrcd,
                "gamecd": gsbrcd[:4],
                "makercd": "01",
                "macadr": macadr,
                "bssid": "0009bf000001",
                "devname": devname,
                "lang": "01",
                "sdkver": "004000",
                "passwd": "testpass",
            },
        )
        assert login_resp.get("returncd") == "001", f"NAS login failed: {login_resp}"
        self.ac_challenge = login_resp["challenge"]
        self.authtoken = login_resp["token"]

        self.sock = socket.create_connection((host, 29900), timeout=5)
        self.buf = ""
        self.inbox: list[dict[str, str]] = []
        self.sesskey = ""
        self.profileid = ""
        self.lc_msg: dict[str, str] = {}

        banner = self.wait_for(lambda m: m.get("lc") == "1")
        srv_chal = banner["challenge"]
        cli_chal = "E2ETESTCHALLENGE0123456789ABCDEF"
        h1 = hashlib.md5(self.ac_challenge.encode("ascii")).hexdigest()
        raw = h1 + (" " * 0x30) + self.authtoken + cli_chal + srv_chal + h1
        gs_response = hashlib.md5(raw.encode("ascii")).hexdigest()

        login_pkt = (
            f"\\login\\\\challenge\\{cli_chal}\\authtoken\\{self.authtoken}"
            f"\\partnerid\\0\\response\\{gs_response}\\firewall\\1\\port\\0"
            f"\\productid\\0\\gamename\\pokemondpds\\namespaceid\\0"
            f"\\sdkrevision\\0\\quiet\\0\\id\\{banner.get('id', '1')}\\final\\"
        )
        self.sock.sendall(login_pkt.encode("ascii"))

        self.lc_msg = self.wait_for(lambda m: m.get("lc") == "2")
        assert self.lc_msg.get("sesskey") and self.lc_msg.get("proof") and self.lc_msg.get("profileid"), (
            f"Incomplete GPCM login reply: {self.lc_msg!r}"
        )
        self.sesskey = self.lc_msg["sesskey"]
        self.profileid = self.lc_msg["profileid"]
        assert 0 < int(self.lc_msg["userid"]) <= 0x7FFFFFFF, (
            f"GPCM \\lc\\2\\ userid out of 32-bit range: {self.lc_msg['userid']}"
        )

    def _fill_inbox(self, timeout: float = 5.0) -> None:
        self.sock.settimeout(timeout)
        part = self.sock.recv(4096).decode("ascii")
        assert part, "GPCM connection closed unexpectedly"
        self.buf += part
        msgs, self.buf = split_gamespy_stream(self.buf)
        self.inbox.extend(msgs)

    def wait_for(self, predicate, timeout: float = 5.0) -> dict[str, str]:
        deadline = time.monotonic() + timeout
        while True:
            for idx, msg in enumerate(self.inbox):
                if predicate(msg):
                    return self.inbox.pop(idx)
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise AssertionError(f"Timed out waiting for GPCM message; inbox={self.inbox!r}, buf={self.buf!r}")
            self._fill_inbox(timeout=rem)

    def drain_until(self, stop_pred, timeout: float = 5.0) -> list[dict[str, str]]:
        """Read all messages in arrival order until stop_pred(collected) is True."""
        collected: list[dict[str, str]] = []
        deadline = time.monotonic() + timeout
        while True:
            while self.inbox:
                collected.append(self.inbox.pop(0))
                if stop_pred(collected):
                    return collected
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise AssertionError(f"Timed out collecting messages; collected={collected!r}, buf={self.buf!r}")
            self._fill_inbox(timeout=rem)

    def send(self, pkt: str) -> None:
        self.sock.sendall(pkt.encode("ascii"))

    def logout_and_close(self) -> None:
        try:
            self.send(f"\\logout\\\\sesskey\\{self.sesskey}\\final\\")
        except OSError:
            pass
        self.sock.close()


def dns_query(dns_ip: str, domain: str, qtype: int = 1, dns_port: int = 53) -> tuple[int, list[str]]:
    txid = 0x4242
    pkt = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    for label in domain.split("."):
        pkt += bytes([len(label)]) + label.encode("ascii")
    pkt += b"\x00" + struct.pack(">HH", qtype, 1)

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(4.0)
    try:
        s.sendto(pkt, (dns_ip, dns_port))
        data, _ = s.recvfrom(4096)
    finally:
        s.close()

    resp_txid, flags, qd, an, _, _ = struct.unpack_from(">HHHHHH", data, 0)
    assert resp_txid == txid
    rcode = flags & 0x0F
    pos = 12
    for _ in range(qd):
        while data[pos] != 0:
            if (data[pos] & 0xC0) == 0xC0:
                pos += 2
                break
            pos += 1 + data[pos]
        else:
            pos += 1
        pos += 4

    ips = []
    for _ in range(an):
        if (data[pos] & 0xC0) == 0xC0:
            pos += 2
        else:
            while data[pos] != 0:
                pos += 1 + data[pos]
            pos += 1
        rtype, _, _, rdlen = struct.unpack_from(">HHIH", data, pos)
        pos += 10
        if rtype == 1 and rdlen == 4:
            ips.append(".".join(str(b) for b in data[pos : pos + 4]))
        pos += rdlen
    return rcode, ips


def test_dns(host: str, expected_ip: str, dns_port: int, public_mode: bool) -> None:
    domains = [
        "conntest.nintendowifi.net",
        "nas.nintendowifi.net",
        "gpcm.gs.nintendowifi.net",
        "gpsp.gs.nintendowifi.net",
        "natneg1.gs.nintendowifi.net",
        "pokemonhg.available.gs.nintendowifi.net",
        "gamestats2.gs.nintendowifi.net",
    ]
    for d in domains:
        rcode, ips = dns_query(host, d, 1, dns_port=dns_port)
        assert rcode == 0 and ips == [expected_ip], (
            f"DNS {host}:{dns_port} -> {d}: expected rcode=0 [{expected_ip}], got rcode={rcode} {ips}"
        )

    rcode_aaaa, ips_aaaa = dns_query(host, "gpcm.gs.nintendowifi.net", 28, dns_port=dns_port)
    assert rcode_aaaa == 0 and ips_aaaa == [], (
        f"Expected NOERROR/empty AAAA for WFC domain, got rcode={rcode_aaaa} {ips_aaaa}"
    )

    if public_mode:
        rcode_any, _ = dns_query(host, "nas.nintendowifi.net", 255, dns_port=dns_port)
        assert rcode_any == 5, f"Expected RCODE=5 (REFUSED) for ANY query in public mode, got {rcode_any}"
        rcode_ext, _ = dns_query(host, "example.com", 1, dns_port=dns_port)
        assert rcode_ext == 5, f"Expected RCODE=5 (REFUSED) for non-WFC query in public mode, got {rcode_ext}"
        print(
            f"[PASS] Public DNS ({len(domains)} WFC domains -> {expected_ip}, "
            f"AAAA empty NOERROR, ANY REFUSED, example.com REFUSED)"
        )
    else:
        rcode, ips = dns_query(host, "example.com", 1, dns_port=dns_port)
        assert rcode == 0 and len(ips) >= 1 and ips[0] != expected_ip, (
            f"Upstream DNS forward failed for example.com: rcode={rcode} {ips}"
        )
        print(f"[PASS] Local DNS ({len(domains)} WFC domains on {host}:{dns_port} + example.com -> {ips[0]})")


def test_conntest(host: str, http_port: int) -> None:
    conn = http.client.HTTPConnection(host, http_port, timeout=5)
    conn.request("GET", "/", headers={"Host": "conntest.nintendowifi.net", "User-Agent": "Nintendo DS"})
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    assert resp.status == 200, f"conntest status={resp.status}"
    assert resp.getheader("X-Organization") == "Nintendo", f"Missing X-Organization header: {resp.getheaders()}"
    assert resp.getheader("Date"), f"Missing Date header: {resp.getheaders()}"
    assert resp.getheader("Content-Length") == str(len(body)), (
        f"Content-Length mismatch: {resp.getheader('Content-Length')} vs {len(body)}"
    )
    assert b"This is test.html page" in body, f"Unexpected conntest body: {body!r}"

    # Raw TCP check: full HTTP/1.0 response arrives atomically in first recv() with clean EOF
    s = socket.create_connection((host, http_port), timeout=5)
    try:
        s.sendall(b"GET / HTTP/1.0\r\nHost: conntest.nintendowifi.net\r\n\r\n")
        first = s.recv(4096)
        assert b"\r\n\r\n" in first and b"This is test.html page" in first, (
            f"Expected full headers+body in first segment, got: {first!r}"
        )
        rest = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            rest += chunk
        assert rest == b"", f"Unexpected trailing bytes: {rest!r}"
    finally:
        s.close()

    print(
        f"[PASS] Conntest HTTP/1.0 200 (X-Organization: Nintendo, Date, "
        f"Content-Length: {len(body)}, single-segment + clean EOF)"
    )


def nas_post(host: str, http_port: int, fields: dict[str, str]) -> dict[str, str]:
    encoded = "&".join(f"{k}={b64ds_encode(v)}" for k, v in fields.items()).encode("ascii")
    conn = http.client.HTTPConnection(host, http_port, timeout=5)
    conn.request(
        "POST",
        "/ac",
        body=encoded,
        headers={
            "Host": "nas.nintendowifi.net",
            "User-Agent": "Nintendo Wi-Fi Network",
            "Content-Type": "application/x-www-form-urlencoded",
            "Content-Length": str(len(encoded)),
        },
    )
    resp = conn.getresponse()
    body = resp.read()
    clen = resp.getheader("Content-Length")
    conn.close()
    assert resp.status == 200, f"NAS POST /ac status={resp.status}: {body!r}"
    assert clen is not None and int(clen) == len(body), f"Content-Length mismatch: {clen} vs {len(body)}"
    return parse_ds_kv(body)


def test_nas_and_gpcm_and_gpsp(host: str, http_port: int) -> None:
    client = GpcmTestClient(host, http_port, "IPKE0001", "MelonDS", macadr="0009bf112233")
    profileid = client.profileid
    lc_userid = int(client.lc_msg["userid"])
    print(f"[PASS] NAS acctcreate (userid={client.userid}) & login (returncd=001, token len={len(client.authtoken)})")

    try:
        client.send(f"\\updatepro\\\\sesskey\\{client.sesskey}\\lastname\\E2ELASTNAME01\\final\\")
        client.send(f"\\getprofile\\\\sesskey\\{client.sesskey}\\profileid\\{profileid}\\id\\2\\final\\")
        pkv = client.wait_for(lambda m: "profileid" in m and "userid" in m and "sig" in m)
        assert pkv.get("profileid") == profileid, f"getprofile profileid mismatch: {pkv!r}"
        pi_userid = int(pkv["userid"])
        assert 0 < pi_userid <= 0x7FFFFFFF, f"GPCM \\pi\\ userid out of 32-bit range: {pi_userid}"
        assert pi_userid == lc_userid, f"GPCM userid mismatch: lc={lc_userid} vs pi={pi_userid}"
        print(
            f"[PASS] GPCM login & getprofile (profileid={profileid}, sesskey={client.sesskey}, "
            f"lc_userid={lc_userid}, pi_userid={pi_userid})"
        )
    finally:
        client.logout_and_close()

    # GPSP TCP 29901 otherslist & search lookups
    gpsp = socket.create_connection((host, 29901), timeout=5)
    try:
        q = f"\\otherslist\\\\numopids\\1\\opids\\{profileid}\\final\\"
        gpsp.sendall(q.encode("ascii"))
        reply = gpsp.recv(4096).decode("ascii")
        assert "\\otherslist\\" in reply and f"\\o\\{profileid}" in reply and "\\oldone\\\\final\\" in reply, (
            f"Unexpected GPSP reply: {reply!r}"
        )
        q_miss = (
            f"\\search\\\\sesskey\\{client.sesskey}\\profileid\\{profileid}"
            "\\namespaceid\\0\\lastname\\NONEXISTENT_LASTNAME\\gamename\\pokemondpds\\final\\"
        )
        gpsp.sendall(q_miss.encode("ascii"))
        reply_miss = gpsp.recv(4096).decode("ascii")
        assert "\\bsrdone\\\\more\\0\\final\\" in reply_miss, f"Unexpected empty GPSP search reply: {reply_miss!r}"

        q_hit = (
            f"\\search\\\\sesskey\\{client.sesskey}\\profileid\\{profileid}"
            "\\namespaceid\\0\\lastname\\E2ELASTNAME01\\gamename\\pokemondpds\\final\\"
        )
        gpsp.sendall(q_hit.encode("ascii"))
        reply_hit = gpsp.recv(4096).decode("ascii")
        assert f"\\bsr\\{profileid}\\" in reply_hit and "\\bsrdone\\\\more\\0\\final\\" in reply_hit, (
            f"Unexpected matching GPSP search reply: {reply_hit!r}"
        )
        print(f"[PASS] GPSP otherslist & search lookups for profileid={profileid}")
    finally:
        gpsp.close()


def _extract_ip_from_bm100(msg_text: str) -> int:
    parts = msg_text.split("|")
    assert "ip" in parts, f"Missing |ip| field in status message: {msg_text!r}"
    ip_val = int(parts[parts.index("ip") + 1])
    assert -2147483648 <= ip_val <= 2147483647, f"Signed 32-bit |ip| overflow risk (52200): {ip_val}"
    return ip_val


def test_two_client_autofriend_live(host: str, http_port: int) -> None:
    ash_hex = "012B0157014CFFFF000000000000FFFF"
    red_hex = "013C01490148FFFF000000000000FFFF"

    cli_a = GpcmTestClient(host, http_port, "E2EA0001", "MelonDS_A", macadr="0009bfaa0001")
    cli_b = None
    try:
        # 1. Client A receives HGRQ on login
        cli_a.wait_for(lambda m: m.get("bm") == "1" and m.get("f") == "1" and m.get("msg") == "HGRQ")

        # 2. Client A sends Trainer Name + enters Wi-Fi Club status 6
        cli_a.send(f"\\bm\\1\\t\\0\\msg\\HGRN:{ash_hex}\\final\\")
        cli_a.send(
            f"\\status\\6\\sesskey\\{cli_a.sesskey}\\statstring\\/SCM/2/SCN/1/VER/3\\locstring\\TESTA\\final\\"
        )

        # 3. Client B logs in after Client A is already waiting in the room
        cli_b = GpcmTestClient(host, http_port, "E2EA0002", "Delta_B", macadr="0009bfbb0002")

        def b_ready(msgs: list[dict[str, str]]) -> bool:
            has_hgrq = any(m.get("bm") == "1" and m.get("msg") == "HGRQ" for m in msgs)
            has_hgrf_a = any(
                m.get("bm") == "1" and m.get("f") == cli_a.profileid and m.get("msg") == f"HGRF:{ash_hex}"
                for m in msgs
            )
            has_bm100_a = any(
                m.get("bm") == "100"
                and m.get("f") == cli_a.profileid
                and "|s|6|ss|/SCM/2/SCN/1/VER/3|ls|TESTA|ip|" in m.get("msg", "")
                for m in msgs
            )
            return has_hgrq and has_hgrf_a and has_bm100_a

        b_msgs = cli_b.drain_until(b_ready, timeout=5.0)
        idx_hgrf_a = next(
            i for i, m in enumerate(b_msgs)
            if m.get("bm") == "1" and m.get("f") == cli_a.profileid and m.get("msg") == f"HGRF:{ash_hex}"
        )
        idx_bm100_a = next(
            i for i, m in enumerate(b_msgs)
            if m.get("bm") == "100" and m.get("f") == cli_a.profileid
            and "|s|6|ss|/SCM/2/SCN/1/VER/3|ls|TESTA|ip|" in m.get("msg", "")
        )
        assert idx_hgrf_a < idx_bm100_a, f"HGRF for A must arrive before bm\\100\\ for A: {b_msgs!r}"
        ip_a = _extract_ip_from_bm100(b_msgs[idx_bm100_a]["msg"])

        # 4. Client B sends its Trainer Name + enters Wi-Fi Club status 6
        cli_b.send(f"\\bm\\1\\t\\0\\msg\\HGRN:{red_hex}\\final\\")
        cli_b.send(
            f"\\status\\6\\sesskey\\{cli_b.sesskey}\\statstring\\/SCM/2/SCN/1/VER/3\\locstring\\TESTB\\final\\"
        )

        # 5. Client A (already connected!) receives B's HGRF and B's bm\100\ live
        def a_ready(msgs: list[dict[str, str]]) -> bool:
            has_hgrf_b = any(
                m.get("bm") == "1" and m.get("f") == cli_b.profileid and m.get("msg") == f"HGRF:{red_hex}"
                for m in msgs
            )
            has_bm100_b = any(
                m.get("bm") == "100"
                and m.get("f") == cli_b.profileid
                and "|s|6|" in m.get("msg", "")
                and "|ls|TESTB|" in m.get("msg", "")
                for m in msgs
            )
            return has_hgrf_b and has_bm100_b

        a_msgs = cli_a.drain_until(a_ready, timeout=5.0)
        idx_hgrf_b = next(
            i for i, m in enumerate(a_msgs)
            if m.get("bm") == "1" and m.get("f") == cli_b.profileid and m.get("msg") == f"HGRF:{red_hex}"
        )
        idx_bm100_b = next(
            i for i, m in enumerate(a_msgs)
            if m.get("bm") == "100" and m.get("f") == cli_b.profileid
            and "|s|6|" in m.get("msg", "") and "|ls|TESTB|" in m.get("msg", "")
        )
        assert idx_hgrf_b < idx_bm100_b, f"HGRF for B must arrive before bm\\100\\ for B: {a_msgs!r}"
        ip_b = _extract_ip_from_bm100(a_msgs[idx_bm100_b]["msg"])

        # 6. Direct matchmaking \bm\1\ relay A -> B
        cli_a.send(f"\\bm\\1\\sesskey\\{cli_a.sesskey}\\t\\{cli_b.profileid}\\msg\\GPCM3vMATtest\\final\\")
        relayed = cli_b.wait_for(
            lambda m: m.get("bm") == "1" and m.get("f") == cli_a.profileid and m.get("msg") == "GPCM3vMATtest",
            timeout=5.0,
        )
        assert relayed["msg"] == "GPCM3vMATtest"

        print(
            f"[PASS] 2-client live auto-friend (A={cli_a.profileid} ip={ip_a}, "
            f"B={cli_b.profileid} ip={ip_b}, HGRQ/HGRN/HGRF->bm\\100\\ ordering + live relay OK)"
        )
    finally:
        if cli_b is not None:
            cli_b.logout_and_close()
        cli_a.logout_and_close()


def test_qr2_available(host: str) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(4.0)
    try:
        pkt = b"\x09\x00\x00\x00\x00pokemonhg\x00"
        s.sendto(pkt, (host, 27900))
        resp, _ = s.recvfrom(1024)
        assert resp == b"\xfe\xfd\x09\x00\x00\x00\x00", f"Unexpected QR2 available reply: {resp.hex()}"
        print("[PASS] QR2 availability check (UDP 27900 -> fefd0900000000)")
    finally:
        s.close()


def test_natneg(host: str, expected_ip: str) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(4.0)
    try:
        # NN_INIT (0x00) with session 0x3df10071, client index 0x00, game 'pokemondpds'
        pkt = (
            b"\xfd\xfc\x1e\x66\x6a\xb2"
            + b"\x03\x00"
            + b"\x3d\xf1\x00\x71"
            + b"\x00\x00\x01"
            + socket.inet_aton(expected_ip)
            + b"\x00\x00"
            + b"pokemondpds\x00"
        )
        s.sendto(pkt, (host, 27901))
        resp, _ = s.recvfrom(1024)
        assert resp[:6] == b"\xfd\xfc\x1e\x66\x6a\xb2" and resp[6:8] == b"\x03\x01", (
            f"Unexpected NATNEG reply: {resp.hex()}"
        )
        print("[PASS] NATNEG NN_INIT handshake (UDP 27901 -> NN_INIT_ACK 0301)")
    finally:
        s.close()


def _qr2_heartbeat(session_raw: bytes, kv_pairs: list[tuple[str, str]]) -> bytes:
    pkt = bytearray([0x03]) + session_raw
    for key, val in kv_pairs:
        pkt += key.encode("ascii") + b"\x00" + val.encode("ascii") + b"\x00"
    pkt += b"\x00"
    return bytes(pkt)


def _read_cstr(buf: bytes, pos: int) -> tuple[str, int]:
    end = buf.index(0, pos)
    return buf[pos:end].decode("ascii"), end + 1


def _recv_until(sock: socket.socket, pred, timeout: float = 4.0) -> tuple[bytes, tuple[str, int]]:
    deadline = time.monotonic() + timeout
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise AssertionError("Timed out waiting for expected UDP packet")
        sock.settimeout(rem)
        data, addr = sock.recvfrom(2048)
        if pred(data):
            return data, addr


def test_same_ip_server_browser_omits_private_ip(host: str) -> None:
    dwc_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dwc_server")
    if dwc_dir not in sys.path:
        sys.path.insert(0, dwc_dir)
    from gamespy.gs_utility import EncTypeX, generate_secret_keys, prepare_rc4_base64

    secret_key = generate_secret_keys(os.path.join(dwc_dir, "gslist.cfg"))["pokemondpds"]
    session_raw = os.urandom(4)
    dummy_pid = "999901"

    qr_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    qr_sock.settimeout(4.0)
    sb_sock = None
    try:
        hb = _qr2_heartbeat(
            session_raw,
            [
                ("localip0", "10.64.0.16"),
                ("localport", "58998"),
                ("natneg", "1"),
                ("statechanged", "1"),
                ("gamename", "pokemondpds"),
                ("publicip", "0"),
                ("publicport", "0"),
                ("numplayers", "0"),
                ("maxplayers", "1"),
                ("dwc_pid", dummy_pid),
                ("dwc_mtype", "2"),
                ("dwc_mresv", "0"),
                ("dwc_mver", "3"),
                ("dwc_eval", "1"),
            ],
        )
        qr_sock.sendto(hb, (host, 27900))
        chal_pkt, _ = _recv_until(
            qr_sock,
            lambda d: len(d) > 7 and d[:3] == b"\xfe\xfd\x01" and d[3:7] == session_raw,
        )
        server_challenge = chal_pkt[7:].rstrip(b"\x00").decode("ascii")

        rc4_reply = prepare_rc4_base64(secret_key, server_challenge)
        qr_sock.sendto(b"\x01" + session_raw + rc4_reply + b"\x00", (host, 27900))
        reg_pkt, _ = _recv_until(
            qr_sock,
            lambda d: d == b"\xfe\xfd\x0a" + session_raw,
        )
        assert reg_pkt == b"\xfe\xfd\x0a" + session_raw

        sb_challenge = b"E2ESB001"
        body = (
            b"\x00\x01\x03"
            + struct.pack("<I", 0)
            + b"pokemondpds\x00"
            + b"pokemondpds\x00"
            + sb_challenge
            + f"dwc_pid = {dummy_pid}\x00".encode("ascii")
            + b"\\dwc_pid\\dwc_mtype\x00"
            + struct.pack(">I", 0x80)
            + struct.pack("<I", 6)
        )
        sb_req = struct.pack(">H", len(body) + 2) + body

        sb_sock = socket.create_connection((host, 28910), timeout=5.0)
        sb_sock.sendall(sb_req)

        raw = bytearray()
        deadline = time.monotonic() + 5.0
        dec = EncTypeX()
        encxkey = bytearray(261)
        payload = bytearray()
        initialized = False
        header_skip = 0

        while time.monotonic() < deadline:
            sb_sock.settimeout(max(0.2, deadline - time.monotonic()))
            try:
                chunk = sb_sock.recv(4096)
            except TimeoutError:
                break
            if not chunk:
                break
            raw.extend(chunk)
            if not initialized and len(raw) >= 20:
                header_len = (raw[0] ^ 0xEC) + 2
                data_start = raw[header_len - 1] ^ 0xEA
                total_hdr = header_len + data_start
                if len(raw) >= total_hdr:
                    init_tail = dec.init(encxkey, secret_key.encode("ascii"), bytearray(sb_challenge), bytes(raw[:total_hdr]))
                    assert init_tail is not None, "Failed to initialize EncTypeX state"
                    rest = bytearray(raw[total_hdr:])
                    dec.func6(encxkey, rest, len(rest))
                    payload.extend(rest)
                    header_skip = len(raw)
                    initialized = True
            elif initialized and len(raw) > header_skip:
                rest = bytearray(raw[header_skip:])
                dec.func6(encxkey, rest, len(rest))
                payload.extend(rest)
                header_skip = len(raw)

            if initialized and payload.endswith(b"\x00\xff\xff\xff\xff"):
                break

        assert initialized, f"ServerBrowser reply too short to initialize EncTypeX: len={len(raw)}"
        assert payload.endswith(b"\x00\xff\xff\xff\xff"), f"Incomplete ServerBrowser reply: {bytes(payload).hex()}"

        pos = 6  # skip 4-byte requester IP + 2-byte requester port
        key_count = struct.unpack_from("<H", payload, pos)[0]
        pos += 2
        assert key_count == 2, f"Expected 2 field headers, got {key_count}"
        for _ in range(key_count):
            _, pos = _read_cstr(payload, pos)
            assert payload[pos] == 0, f"Expected trailing nul after field header at {pos}"
            pos += 1

        flags = payload[pos]
        assert (flags & 0x04) != 0, f"Expected CONNECT_NEGOTIATE_FLAG in flags=0x{flags:02x}"
        assert (flags & 0x02) == 0, f"PRIVATE_IP_FLAG should be omitted for same-IP peer, flags=0x{flags:02x}"
        assert (flags & 0x20) == 0, (
            f"NONSTANDARD_PRIVATE_PORT_FLAG should be omitted for same-IP peer, flags=0x{flags:02x}"
        )
        print(f"[PASS] ServerBrowser same-IP PRIVATE_IP_FLAG omission (flags=0x{flags:02x}, CONNECT_NEGOTIATE set)")
    finally:
        if sb_sock is not None:
            sb_sock.close()
        try:
            close_hb = _qr2_heartbeat(
                session_raw,
                [
                    ("gamename", "pokemondpds"),
                    ("statechanged", "2"),
                    ("publicip", "0"),
                    ("publicport", "0"),
                ],
            )
            qr_sock.sendto(close_hb, (host, 27900))
        except OSError:
            pass
        qr_sock.close()


def test_same_ip_natneg_relay(host: str, expected_ip: str) -> None:
    expected_relay_ip = "127.0.0.1" if host == "127.0.0.1" else expected_ip
    expected_relay_ip_bytes = socket.inet_aton(expected_relay_ip)
    expected_relay_port_bytes = struct.pack(">H", 27901)
    cookie = struct.pack(">I", 0x9AF10071)

    def nn_init_pkt(port_type: int, client_idx: int) -> bytes:
        return (
            b"\xfd\xfc\x1e\x66\x6a\xb2\x03\x00"
            + cookie
            + bytes([port_type, client_idx, 1])
            + socket.inet_aton("10.64.0.16")
            + b"\x00\x00pokemondpds\x00"
        )

    def nn_ack_pkt(client_idx: int) -> bytes:
        return (
            b"\xfd\xfc\x1e\x66\x6a\xb2\x03\x06"
            + cookie
            + bytes([0x90, client_idx, 0x01])
            + socket.inet_aton("10.64.0.16")
            + b"\x00\x90"
        )

    a_game = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    a_ctrl = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    b_game = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    b_ctrl = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for sock in (a_game, a_ctrl, b_game, b_ctrl):
        sock.bind(("0.0.0.0", 0))
        sock.settimeout(4.0)

    try:
        # 1. Peer A initializes game socket (port_type=0) + control socket (port_type=1)
        a_game.sendto(nn_init_pkt(0, 0), (host, 27901))
        a_ctrl.sendto(nn_init_pkt(1, 0), (host, 27901))
        _recv_until(a_game, lambda d: d[:6] == b"\xfd\xfc\x1e\x66\x6a\xb2" and d[7] == 0x01 and d[8:12] == cookie)
        _recv_until(a_ctrl, lambda d: d[:6] == b"\xfd\xfc\x1e\x66\x6a\xb2" and d[7] == 0x01 and d[8:12] == cookie)

        # 2. Peer B initializes game socket + control socket on same external IP
        b_game.sendto(nn_init_pkt(0, 1), (host, 27901))
        b_ctrl.sendto(nn_init_pkt(1, 1), (host, 27901))

        conn_a, _ = _recv_until(
            a_ctrl,
            lambda d: d[:6] == b"\xfd\xfc\x1e\x66\x6a\xb2" and d[7] == 0x05 and d[8:12] == cookie,
        )
        conn_b, _ = _recv_until(
            b_ctrl,
            lambda d: d[:6] == b"\xfd\xfc\x1e\x66\x6a\xb2" and d[7] == 0x05 and d[8:12] == cookie,
        )
        _recv_until(b_game, lambda d: d[:6] == b"\xfd\xfc\x1e\x66\x6a\xb2" and d[7] == 0x05 and d[8:12] == cookie)

        for label, conn_pkt in (("Peer A", conn_a), ("Peer B", conn_b)):
            assert conn_pkt[12:16] == expected_relay_ip_bytes, (
                f"{label} NN_CONNECT IP={socket.inet_ntoa(conn_pkt[12:16])}, expected {expected_relay_ip}"
            )
            assert conn_pkt[16:18] == expected_relay_port_bytes, (
                f"{label} NN_CONNECT port={struct.unpack('>H', conn_pkt[16:18])[0]}, expected 27901"
            )

        # 3. Acknowledge NN_CONNECT from control sockets
        a_ctrl.sendto(nn_ack_pkt(0), (host, 27901))
        b_ctrl.sendto(nn_ack_pkt(1), (host, 27901))
        time.sleep(0.1)

        # 4. Verify bidirectional NN_CONNECT_PING (0x07) relay between game sockets
        ping_ab = (
            b"\xfd\xfc\x1e\x66\x6a\xb2\x03\x07"
            + cookie
            + expected_relay_ip_bytes
            + expected_relay_port_bytes
            + b"\x00\x00"
        )
        a_game.sendto(ping_ab, (host, 27901))
        got_ab, src_ab = _recv_until(b_game, lambda d: d == ping_ab)
        assert got_ab == ping_ab and src_ab[1] == 27901

        ping_ba = ping_ab[:-2] + b"\x01\x00"
        b_game.sendto(ping_ba, (host, 27901))
        got_ba, src_ba = _recv_until(a_game, lambda d: d == ping_ba)
        assert got_ba == ping_ba and src_ba[1] == 27901

        # 5. Verify bidirectional GT2 game traffic relay
        gt2_ab = b"\xfe\xfe\x00\x01HGRL_BATTLE_A_TO_B"
        a_game.sendto(gt2_ab, (host, 27901))
        relayed_ab, src_gt2_ab = _recv_until(b_game, lambda d: d == gt2_ab)
        assert relayed_ab == gt2_ab and src_gt2_ab[1] == 27901

        gt2_ba = b"\xfe\xfe\x00\x02HGRL_BATTLE_B_TO_A"
        b_game.sendto(gt2_ba, (host, 27901))
        relayed_ba, src_gt2_ba = _recv_until(a_game, lambda d: d == gt2_ba)
        assert relayed_ba == gt2_ba and src_gt2_ba[1] == 27901

        # 6. Verify NN_REPORT (0x0D) still gets handled locally without leaking to peer game socket
        report_pkt = (
            b"\xfd\xfc\x1e\x66\x6a\xb2\x03\x0d"
            + cookie
            + b"\x00\x00\x01\x00\x00\x00\x06\x00\x00\x00\x00"
            + b"pokemondpds".ljust(50, b"\x00")
        )
        assert len(report_pkt) == 73
        a_ctrl.sendto(report_pkt, (host, 27901))
        ack_pkt, _ = _recv_until(
            a_ctrl,
            lambda d: d[:6] == b"\xfd\xfc\x1e\x66\x6a\xb2" and d[7] == 0x0E and d[8:12] == cookie,
        )
        assert ack_pkt[7] == 0x0E

        b_game.settimeout(0.3)
        try:
            stray, _ = b_game.recvfrom(2048)
            assert stray[:8] != b"\xfd\xfc\x1e\x66\x6a\xb2\x03\x0d", "NN_REPORT leaked into game relay"
        except TimeoutError:
            pass

        print(f"[PASS] Same-IP NATNEG + UDP 27901 relay ({expected_relay_ip}:27901 ping & GT2 A<->B + NN_REPORT)")
    finally:
        for sock in (a_game, a_ctrl, b_game, b_ctrl):
            sock.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="E2E verification suite for HgReloaded WFC Server")
    parser.add_argument(
        "--host",
        default=os.environ.get("WFC_TEST_HOST", "127.0.0.1"),
        help="Target WFC server IPv4 or hostname (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--expected-ip",
        default=None,
        help="Expected IPv4 returned by WFC DNS A queries (defaults to --host)",
    )
    parser.add_argument("--dns-port", type=int, default=53, help="WFC DNS UDP port (default: 53)")
    parser.add_argument("--http-port", type=int, default=80, help="WFC HTTP TCP port (default: 80)")
    parser.add_argument(
        "--public-mode",
        action="store_true",
        help="Assert non-WFC and ANY queries return REFUSED (public VPS DNS mode)",
    )
    args = parser.parse_args()

    expected_ip = args.expected_ip or socket.gethostbyname(args.host)
    test_dns(args.host, expected_ip, args.dns_port, args.public_mode)
    test_conntest(args.host, args.http_port)
    test_nas_and_gpcm_and_gpsp(args.host, args.http_port)
    test_two_client_autofriend_live(args.host, args.http_port)
    test_qr2_available(args.host)
    test_natneg(args.host, expected_ip)
    test_same_ip_server_browser_omits_private_ip(args.host)
    test_same_ip_natneg_relay(args.host, expected_ip)
    print("\nALL E2E CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
