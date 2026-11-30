# HgReloaded-WFC-Server

Self-hosted Nintendo WFC & GameSpy server for **Pokémon HeartGold Reloaded**, packaged for **zero home-IP exposure** via Docker on any Linux cloud VPS.

## Privacy & Architecture (Zero Home-IP Exposure)

- **No hardcoded IP in the ROM:** [HeartGold Reloaded](https://github.com/gamecorner-033/Heartgold-Reloaded) only applies standard NoSSL URL patches (`https://` → `http://` on `nintendowifi.net`), 32-slot Wi-Fi Club room support, and live GPCM `HGRQ`/`HGRN`/`HGRF` auto-friend hooks. No server IP or private hostname is embedded in the game.
- **Why a cloud VPS is required for internet play:** Nintendo DS WFC setups only accept a numeric **IPv4 DNS server** and need both UDP and TCP GameSpy ports on that same IP (`UDP 53, 27900, 27901` and `TCP 80, 28910, 29900, 29901, 29920`). Home port-forwarding or DDNS exposes your home IP, while HTTP tunnels like Cloudflare Tunnel cannot forward UDP 53 / GameSpy UDP+TCP traffic. Running this server on a cheap cloud VPS keeps your home network completely private.

## Required Firewall Ports

| Protocol | Port(s) | Service |
| --- | --- | --- |
| UDP | `53` | Custom WFC DNS server (non-recursive in public mode) |
| TCP | `80` | HTTP/1.0 router (`conntest`, `nas`, `gamestats`, `dls1`, `sake`) |
| UDP | `27900` | GameSpy QR2 availability & server query |
| UDP | `27901` | GameSpy NAT Negotiation (peer connection setup) |
| TCP | `28910` | GameSpy Server Browser |
| TCP | `29900` | GameSpy Profile Manager (GPCM + live auto-friend lobby) |
| TCP | `29901` | GameSpy Peer Search Provider (GPSP) |
| TCP | `29920` | GameSpy GameStats |

## Public DNS Security Guarantees

When `WFC_PUBLIC_IP` (or `--public-ip`) is set:
- **Non-recursive by default:** Queries for non-WFC domains immediately return `RCODE=5 (REFUSED)` with `RA=0` and zero upstream forwarding — never acts as an open DNS resolver.
- **`ANY` queries refused:** `TYPE ANY (255)` queries return `RCODE=5 (REFUSED)` to prevent DNS amplification abuse.
- **Per-IP token-bucket rate limit:** Defaults to `30 qps` (`60` burst) per source IP (`WFC_DNS_RATE_LIMIT`).
- **`network_mode: host`:** Docker preserves each player's real public IP for GPCM `|ip|` status relays and UDP `27901` NATNeg traversal.

## Cloud VPS Deployment (Recommended)

Works on **Oracle Cloud Always Free**, **Hetzner (~$4/mo)**, **DigitalOcean**, **Vultr**, or any Ubuntu/Debian x86_64/ARM64 VPS with Docker and a public IPv4.

1. **Install Docker** on your VPS (`curl -fsSL https://get.docker.com | sh`).
2. **Clone and prepare the server:**
   ```bash
   git clone https://github.com/gamecorner-033/HgReloaded-WFC-Server.git
   cd HgReloaded-WFC-Server
   sudo bash deploy/vps-setup.sh
   ```
   > **Important:** Make sure you also open `UDP 53, 27900, 27901` and `TCP 80, 28910, 29900, 29901, 29920` in your cloud provider's web firewall / Security List (for example Oracle Cloud VCN Ingress Rules or Hetzner Cloud Firewall).
3. **Configure `.env` with your VPS's public IPv4 (never your home IP):**
   ```bash
   cp .env.example .env
   nano .env   # set WFC_PUBLIC_IP=<YOUR_VPS_PUBLIC_IPV4>
   ```
4. **Start persistently with Docker Compose:**
   ```bash
   docker compose up -d --build
   docker compose logs -f
   ```
   SQLite databases (`gpcm.db`, `storage.db`) and logs persist under `./data`.
5. **Verify end-to-end from another machine:**
   ```bash
   python3 test_wfc_e2e.py --host <YOUR_VPS_PUBLIC_IPV4> --public-mode
   ```

## Player Setup

Once your VPS is running, players configure only DNS on their device/emulator:

- **Primary DNS:** `<YOUR_VPS_PUBLIC_IPV4>`
- **Secondary DNS:** `1.1.1.1` or `8.8.8.8`
- **ROM:** Any Pokémon HeartGold Reloaded ROM built from [Heartgold-Reloaded](https://github.com/gamecorner-033/Heartgold-Reloaded) via `make`

Supported clients:
- **melonDS / PokeFlower (Windows & Android):** WFC Setup → Auto-obtain IP Address **Yes** / Auto-obtain DNS **No** → enter Primary & Secondary DNS above (make sure melonDS is in **Indirect** / slirp mode on shared hosts or Direct Wifi on bridged LAN).
- **Delta (iOS):** Settings → Nintendo DS → WFC Server → Custom → `<YOUR_VPS_PUBLIC_IPV4>`.
- **Nintendo DS / 3DS hardware:** System / WFC Connection Settings → Auto-obtain DNS **No** → enter Primary & Secondary DNS above.

## Local LAN / Tailscale Testing

For quick local-network testing without a VPS (on Windows, macOS, or Linux with Python 3.11+ and `pip install -r requirements.txt`):

```bash
python start_wfc_server.py
```

On Windows, run `Allow-WFC-Firewall-Admin.bat` once as Administrator if a phone on the same Wi-Fi network needs access, or double-click `Start-WFC-Server.bat`. Local mode (without `--public-ip`) automatically detects your LAN / Tailscale IP and keeps local DNS forwarding enabled.

## License & Credits

- Server launcher, hardened WFC DNS server, HTTP/1.0 proxy, and Docker deployment configuration are provided alongside the bundled `dwc_server/` under **GNU Affero General Public License v3.0** ([LICENSE](LICENSE)).
- Based on [`dwc_network_server_emulator-py-3`](https://github.com/IrishBruseForks/dwc_network_server_emulator-py-3) (`dwc_server/`), enhanced with live Gen 4 Trainer Name syncing (`HGRQ`/`HGRN`/`HGRF`), automatic mutual buddy registration, signed 32-bit `|ip|` overflow protection (`52200` fix), and HTTP/1.0 `Content-Length` atomic framing for DS/melonDS `libslirp`.
