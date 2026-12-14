# ⚡ Warp Migration Engine — LuaJIT 2.1 + FFI Edition

**High-Performance Layer 3 Kernel Handshake Migration Engine for Cloudflare WARP**  
Zero-compilation, zero-allocation hot-path **QUIC / MASQUE** & **WireGuard** engine written in **LuaJIT 2.1 + FFI**, enhanced with **Official Cloudflare WARP Auto-Configuration**, **Status-Driven (`warp-cli --listen --json status`) Migration with AI-Adaptive Grace (`1.0s`–`5.0s`)**, and a **Dual-Perspective Self-Learning AI Brain**.

---

## 🌟 Why LuaJIT 2.1 + FFI? (Comparison with the Rust Edition)

| Feature | Rust Edition (`warp-migration-engine`) | LuaJIT 2.1 + FFI Edition (This Repo) |
| :--- | :--- | :--- |
| **Focus & Architecture** | Dual-mode (23 `.rs` files, ~3,849 lines) | **Unified QUIC / MASQUE & WireGuard Engine** (4 `.lua` core modules) |
| **Compile Time** | Cargo release build required | **0 seconds** (Instant execution + JIT machine code) |
| **External Dependencies** | Tokio, WinDivert-rs, Clap, Serde, Socket2 | **Zero** (Standalone `luajit.exe` / `luajit`) |
| **Hot-Path Memory** | Heap-managed `Vec<u8>` buffers | **Zero-Allocation** preallocated `ffi.new` buffers |
| **Official WARP Integration** | Manual CLI setup required | **Auto-Config & Per-Engine Saved Profile** (`MASQUE` / `WireGuard`, Relay Split-Tunnel Exclude) |
| **Migration Logic** | Static count triggers | **Official WARP `Connected`-Driven + AI Grace (`1.0s`–`5.0s`)**, Rekeys Direct |
| **Runtime Intelligence** | Static logs | **Dual-Perspective AI Brain** (Welford + Discounted UCB1 + `evolved_policy.lua` + 200-pkt Ring Buffer + Unified Logs) |
| **Protocol Compatibility** | 17 Camouflage Masks | **100% Identical Wire Format** (Interoperable with Rust relay/client) |

---

## 🚀 Key Features

### 1. Native Official Cloudflare WARP Client Support (`warp-cli` Auto-Setup)
Works directly alongside the **Official Cloudflare WARP Windows Client** in both **Full Tunnel (`mode warp`)** and **Local Proxy (`mode proxy`)**, supporting both **QUIC / MASQUE** and **WireGuard**:
- Saves your **Relay Server (`IP:PORT` or `[IPv6]:PORT`)** and independent per-engine **Cloudflare WARP Endpoints**:
  - **QUIC / MASQUE** default: `[2606:4700:103::2]:8443`
  - **WireGuard** default: `[2606:4700:d1::bc72:6085]:1070`
- Automatically configures `warp-cli.exe` before every run:
  - Sets `mode warp` (Full Tunnel) or `mode proxy`
  - Sets `warp-cli tunnel protocol set MASQUE` (`+ h3-only`) or `WireGuard`
  - Applies target endpoint (`warp-cli tunnel endpoint set`) and custom **Tunnel MTU (`1280`–`1380`, default `1280`)** via `warp-cli tunnel mtu set` (automatically disabling PMTUD to prevent dual-tunnel fragmentation)
  - **Automatically excludes `<RELAY_IP>` from WARP Split Tunnel** (`warp-cli tunnel ip add <IP>`, supporting both IPv4 `/32` and IPv6 `/128`) so WARP's internal Windows WFP firewall never blocks outbound handshake packets to your relay.
- Saves everything in `config.json` — on all future runs it skips repetitive setup questions and asks **only** which Camouflage Protocol (`0..17`, or `r` to reconfigure) to use!
- Optionally auto-runs `warp-cli connect` immediately after WinDivert opens so zero initial packets are missed.

### 2. All 17 Named Layer-4 Camouflage Protocols (`common.lua`)
Full named selection menu (`0..17`) using raw `uint8_t` FFI buffers and `bit.*` operations:

| ID | Key | Description |
| :--- | :--- | :--- |
| `0` | `auto` | AI Smart Auto-Rotation (Discounted UCB1 Tier-1 Masks) |
| `1` | `junk` | Classic Random Junk (AmneziaWG) |
| `2` | `quic_v1` | QUIC v1 / HTTP/3 Short Header (`0x43`) |
| `3` | `quic_v2` | QUIC v2 / RFC 9369 Initial Header (`0xD0`) |
| `4` | `webrtc` | WebRTC / SRTP Audio Video Stream (`RTP v2`) *(Tier-1)* |
| `5` | `dtls` | DTLS 1.2 Application Data Record *(Tier-1)* |
| `6` | `dns` | DNS Query (Standard RFC 1035) |
| `7` | `esp` | IPsec NAT-T ESP (Enterprise Tunnel) *(Tier-1, Default Mode 2)* |
| `8` | `utp` | uTP BitTorrent (State Data Packet) |
| `9` | `raknet` | RakNet Gaming (Minecraft Bedrock) |
| `10` | `stun` | STUN / ICE Binding Request (RFC 5389) *(Tier-1)* |
| `11` | `turn` | TURN ChannelData (Relayed Media) |
| `12` | `steam` | Steam / Valve Source Query (CS:GO) |
| `13` | `sdr` | Steam Datagram Relay (CS2 SDR Transport) |
| `14` | `riot` | Riot Games (Valorant / LoL Media) |
| `15` | `zoom` | Zoom Media Stream (RTP Video / Voice) |
| `16` | `rdp` | Microsoft RDP over UDP (MS-RDPEUDP) |
| `17` | `discord` | Discord Voice & Media (Opus Audio) |

### 3. Dual-Stack IPv4/IPv6 & `Connected`-Driven Migration (`client.lua`)
- **Full Dual-Stack IPv4 & IPv6 Support (incl. Cross-Family Translation):** Supports IPv4 and IPv6 for both Relay Server and Cloudflare WARP endpoints (`2606:4700:100::/46`, `2606:4700:d0::/47`, and custom endpoints), using `ws2_32` + `iphlpapi` (`GetBestInterfaceEx`) to resolve local interface indices and seamlessly bridge IPv4↔IPv6 when Relay and WARP use different address families.
- **Zero-Blocking `warp-cli --listen --json status` Watcher:** Monitors Official WARP's exact daemon state via Win32 pipes (`CreatePipe` + `PeekNamedPipe`) with zero hot-path blocking.
- **AI-Adaptive Post-Connect Grace (`1.0s`–`5.0s`):** Routes the initial handshake via Relay until `warp-cli` reports `Connected`, waits an AI-tuned grace window (`1.0s` default for WireGuard, `3.5s` default for QUIC/MASQUE, persisted in `brain_state.json`), and switches to Direct Wire-Speed. All subsequent traffic—including re-handshakes and 120s WireGuard rekeys—stays Direct until `warp-cli` disconnects.
- **AI-Adaptive Pre-Direct Fake/Lead-In (`3`–`5` Packets):** Before sending real Direct traffic after migration, injects a UCB1-tuned burst of `3` to `5` fake/lead-in packets (`48B`–`240B`) using the exact selected camouflage protocol (`brain_state.json`), learning which burst size yields the cleanest Direct RX flow per protocol.

### 4. Ultra-Lightweight Linux Epoll Relay (`server.lua`)
- Direct `ffi.C` bindings to Linux `socket`, `bind`, `recvfrom`, `sendto`, and `epoll` (`__attribute__((packed))`).
- Dual-stack IPv4 + lazy-allocated IPv6 upstream sockets, IPv6 flow-label normalization, 60-second inactivity auto-purge, FD exhaustion protection (LRU eviction), and zero user-IP disk logging.

### 5. Dual-Perspective Self-Learning AI Brain & Unified Logging (`telemetry.lua`)
- **Unified Pipeline:** Every lifecycle phase, WARP auto-config action, handshake, migration, 15s throughput heartbeat, and AI RCA summary writes cohesively to **Console**, **`wme_session.log`**, and **`ai_report.json`**.
- **Internal Code Brain:** `jit.attach` trace profiler, memory monitor, 5×5 phase transition matrix, and `autonomous_upgrade_blueprint`.
- **External Network Brain:** Welford online baseline, `Discounted UCB1` ($\gamma = 0.90$) with circadian buckets & 15% hysteresis, live **Idle vs. Throttled Path Detector** (`is_path_throttled`), `Endpoint Guard` (60s), `Port Guard` (120s), 200-packet Ring Buffer, and contract-verified `evolved_policy.lua` (`<1ms` auto-rollback).

---

## 📦 Quick Start (Windows Client)

1. Ensure `luajit.exe`, `lua51.dll`, `WinDivert.dll`, and `WinDivert64.sys` are in the project directory.
2. Double-click **`run_test.bat`** (auto-elevates to Administrator).
3. On first run, choose a Camouflage Protocol (`0..17`), enter your **Relay IP:PORT** and **WARP Endpoint IP:PORT**, and allow **Official Cloudflare WARP Auto-Setup**. On all subsequent runs, only select your Protocol (`0..17`, or `r` to reconfigure).
4. Runtime controls:
   - `[Enter]` — Re-Arm relay manually
   - `[S]` — Save live diagnostic snapshot to `ai_report.json` + `wme_session.log`
   - `[Ctrl+C]` — Flush unified telemetry & exit cleanly

---

## 🖥️ Server Deployment (Linux VPS)

Upload `server.lua`, `common.lua`, and `deploy_server.sh` to your Linux VPS (Ubuntu/Debian/Alpine):

```bash
chmod +x deploy_server.sh
./deploy_server.sh 4678
```

Or run directly with LuaJIT (single port or multiple protocol-matched ports, e.g. `443 3478 4500`):

```bash
luajit server.lua 4678
# or multi-port on un-NATed IPv6 / direct VPS:
luajit server.lua 443 3478 4500
```

---

## 🌐 BGP Routing & Same-Datacenter Multi-Location Architecture

1. **BGP-Driven Datacenter Binding:** In standard Cloudflare services, BGP routes packets via the shortest path to the nearest PoP, and the exit IP reflects that datacenter's country.
2. **Same-DC BGP Hunting & IPv6 Geofeed Multi-Location (for WARP):**
   - Unlike traditional handshake migration (e.g., anchoring a session on a distant US PoP and forwarding traffic across oceans), Cloudflare's **German datacenter (FRA)** holds IP pools for multiple nearby countries simultaneously.
   - **Approach A (BGP-Aligned Relays):** Relays or VPNs nominally located in other countries whose BGP path enters Cloudflare's **German PoP** anchor the WARP session directly in Germany while receiving the exit IP of the relay's country (e.g., Switzerland exit IP at German PoP latency).
   - **Approach B (IPv6 Subnet + Geofeed):** A single German VPS with an IPv6 range can register different `/64` subnets in **Geofeed** under nearby countries (e.g., Switzerland, Netherlands, France). Its BGP path still enters Cloudflare Germany directly, while the source subnet selects a clean exit IP for that country on the same low-latency German PoP.
3. **Why This Architecture Is Future-Proof & WireGuard-Compatible:**
   - **QUIC / MASQUE** allows cross-datacenter session migration, whereas **Cloudflare WireGuard** locks each session to its initial datacenter and does not forward across PoPs.
   - Because the initial handshake is already anchored on the **same datacenter** (e.g., Germany) that your direct path reaches via BGP, **both QUIC/MASQUE and WireGuard** work reliably—even if cross-datacenter migration is ever restricted.
4. **Endpoint Selection vs. BGP Path:**
   - Choosing different Cloudflare WARP endpoints (IPv4 or IPv6) can influence which PoP your direct path lands on (for instance, certain IPv4 endpoints may route from an ISP to a neighboring PoP instead of Germany, while IPv6 or BGP-aligned IPv4 endpoints reach Germany).
   - Ultimately, the **BGP routing path** between the client/relay and Cloudflare is the primary factor: for WireGuard, ensure the chosen endpoint's direct BGP path and the relay's BGP path converge on the **same datacenter** (both IPv4↔IPv6 and same-family work once they share the same PoP).

---

## 🧪 Running Unit Tests

```bat
luajit.exe test_suite.lua
```

Verifies `WINDIVERT_ADDRESS` x64 ABI (64 bytes), RFC 9000 Varint & coalesced QUIC parsing, all 17 camouflage protocols, Cloudflare IPv4 & IPv6 ranges, ports & dual-stack endpoint parsing, IPv4/IPv6 UDP checksums, Welford/UCB1 math, idle vs. throttled path detection, Digital Twin contract validation, sandbox security, auto-rollback, and unified logging.

---

## 📄 License

MIT License
