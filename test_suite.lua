-- test_suite.lua: Automated verification of Common, RFC 9000, Checksums, Telemetry & WinDivert ABI
local ffi = require("ffi")
local C = require("common")
local T = require("telemetry")

-- 1. Verify WinDivert 2.2.2 WINDIVERT_ADDRESS size (must be 64 bytes on x64)
ffi.cdef[[
    typedef struct {
        int64_t  Timestamp;
        uint32_t Layer:8;
        uint32_t Event:8;
        uint32_t Sniffed:1;
        uint32_t Outbound:1;
        uint32_t Loopback:1;
        uint32_t Impostor:1;
        uint32_t IPv6:1;
        uint32_t IPChecksum:1;
        uint32_t TCPChecksum:1;
        uint32_t UDPChecksum:1;
        uint32_t Reserved1:8;
        uint32_t Reserved2;
        uint8_t  Reserved3[48];
    } TEST_WINDIVERT_ADDRESS;
]]
assert(ffi.sizeof("TEST_WINDIVERT_ADDRESS") == 64, "WINDIVERT_ADDRESS must be 64 bytes")
print("[PASS] WINDIVERT_ADDRESS sizeof == 64 bytes")

-- 2. Verify RFC 9000 Varint parsing
local b = ffi.new("uint8_t[8]")
b[0] = 25
local v1, c1 = C.parse_quic_varint(b, 0, 1)
assert(v1 == 25 and c1 == 1, "1-byte varint failed")

b[0] = 0x40; b[1] = 0x16
local v2, c2 = C.parse_quic_varint(b, 0, 2)
assert(v2 == 22 and c2 == 2, "2-byte varint failed")

b[0] = 0x80; b[1] = 0x00; b[2] = 0x01; b[3] = 0x00
local v3, c3 = C.parse_quic_varint(b, 0, 4)
assert(v3 == 256 and c3 == 4, "4-byte varint failed")
print("[PASS] RFC 9000 Varint (1B, 2B, 4B)")

-- 3. Verify Coalesced QUIC Packet Dissection (40B Initial + 30B Handshake = 70B)
local qbuf = ffi.new("uint8_t[70]")
qbuf[0] = 0xc0; qbuf[4] = 1; qbuf[5] = 8; qbuf[14] = 8; qbuf[23] = 0; qbuf[24] = 15
qbuf[40] = 0xe0; qbuf[44] = 1; qbuf[45] = 8; qbuf[54] = 8; qbuf[63] = 6
local kinds = ffi.new("uint8_t[8]")
local fbytes = ffi.new("uint8_t[8]")
local qcnt = C.inspect_all_quic_packets(qbuf, 0, 70, kinds, fbytes)
assert(qcnt == 2 and kinds[1] == C.QUIC_LONG_INITIAL and kinds[2] == C.QUIC_LONG_HANDSHAKE, "Coalesced QUIC failed")
print("[PASS] Coalesced QUIC Dissection (Initial + Handshake)")

-- 3b. Verify WireGuard & Cloudflare WARP clientid Packet Dissection
local wg_init = ffi.new("uint8_t[149]")
wg_init[0] = 1; wg_init[1] = 0xab; wg_init[2] = 0xcd; wg_init[3] = 0xef
assert(C.inspect_wireguard_packet(wg_init, 0, 148) == C.WG_HANDSHAKE_INIT, "WG Init 148B failed")
assert(C.inspect_wireguard_packet(wg_init, 0, 149) == C.WG_HANDSHAKE_INIT, "WG Init 149B failed")
assert(C.extract_wg_clientid(wg_init, 0, 148) == "abcdef", "WG clientid extract failed")
local wg_resp = ffi.new("uint8_t[92]"); wg_resp[0] = 2
assert(C.inspect_wireguard_packet(wg_resp, 0, 92) == C.WG_HANDSHAKE_RESP, "WG Resp 92B failed")
local wg_cook = ffi.new("uint8_t[64]"); wg_cook[0] = 3
assert(C.inspect_wireguard_packet(wg_cook, 0, 64) == C.WG_COOKIE_REPLY, "WG Cookie 64B failed")
local wg_data = ffi.new("uint8_t[32]"); wg_data[0] = 4
assert(C.inspect_wireguard_packet(wg_data, 0, 32) == C.WG_TRANSPORT_DATA, "WG Data 32B failed")
assert(C.is_cloudflare_wg_port(2408) == true and C.is_cloudflare_wg_port(500) == true, "WG port check failed")
print("[PASS] WireGuard & Cloudflare WARP clientid Dissection")

-- 4. Verify all 17 Camouflage Protocols (Outbound, Inbound, Lead-In)
local hdr = ffi.new("uint8_t[8]")
local lbuf = ffi.new("uint8_t[1500]")
for pid = 1, 17 do
    C.build_outbound_camo(pid, 1, hdr, 0)
    C.build_inbound_camo(pid, 1, hdr, 0)
    local sz = C.build_lead_payload(pid, 96, 2, 1700000000, 1700000000, lbuf)
    assert(sz == 96, "Lead payload size mismatch for proto " .. pid)
end
print("[PASS] All 17 Camouflage Protocols (Outbound, Inbound, Lead-In)")

-- 5. Verify Cloudflare WARP IPv4 ranges & Ports
assert(C.is_cloudflare_ip_v4(162, 159, 198) == true)
assert(C.is_cloudflare_ip_v4(188, 114, 97) == true)
assert(C.is_cloudflare_ip_v4(8, 8, 8) == false)
assert(C.is_cloudflare_port(8095) == true)
assert(C.is_cloudflare_port(5203) == true)
assert(C.is_cloudflare_port(2408) == false)
assert(C.is_cloudflare_port(80) == false)
local env_buf = ffi.new("uint8_t[16]")
local dst_ip_t = ffi.new("uint8_t[4]", {162, 159, 198, 2})
C.build_outbound_camo(7, 1, hdr, 0)
C.pack_relay_env_v4(env_buf, 0, hdr, dst_ip_t, 8095, 7)
assert(env_buf[8] == 162 and env_buf[11] == 2 and C.get_be16(env_buf, 12) == 8095 and env_buf[14] == 7 and env_buf[15] == C.ADDR_TYPE_IPV4, "pack_relay_env_v4 failed")
assert(T.E2E_SYSTEM_MODEL.server_contract.session_ttl_s == C.RELAY_SESSION_TTL_S, "E2E contract TTL sync failed")
local ep_ip, ep_port = C.parse_endpoint_str("162.159.198.2:8095", 8095)
assert(ep_ip == "162.159.198.2" and ep_port == 8095, "parse_endpoint_str failed")
local ep_ip2, ep_port2 = C.parse_endpoint_str("203.0.113.10", 4678)
assert(ep_ip2 == "203.0.113.10" and ep_port2 == 4678, "parse_endpoint_str default port failed")
assert(C.format_protocol_label(7):find("esp", 1, true) ~= nil, "format_protocol_label failed")
print("[PASS] Cloudflare WARP IPv4 Ranges, Ports & Endpoint Parser")

-- 6. Verify IPv4 + UDP Checksum & Packet Builder
local src_ip = ffi.new("uint8_t[4]", {192, 168, 1, 10})
local dst_ip = ffi.new("uint8_t[4]", {162, 159, 198, 2})
local pkt = ffi.new("uint8_t[256]")
local tlen = C.build_ipv4_udp_packet(pkt, src_ip, dst_ip, 50000, 8095, lbuf, 48)
assert(tlen == 20 + 8 + 48, "Packet length mismatch")
assert(C.calc_ipv4_checksum(pkt, 20) == C.get_be16(pkt, 10), "IPv4 checksum mismatch")
print("[PASS] IPv4/UDP Checksum & Packet Builder")

-- 6b. Verify IPv6 Parser, Formatter, Cloudflare IPv6 Ranges, 28B Envelope & IPv6/UDP Builder
local v6a = ffi.new("uint8_t[16]")
assert(C.parse_ipv6_str("2001:db8:1103:7116:6:0:5:2", v6a) == true, "Full IPv6 parse failed")
assert(v6a[0] == 0x20 and v6a[1] == 0x01 and v6a[14] == 0x00 and v6a[15] == 0x02, "IPv6 bytes mismatch")
assert(C.format_ipv6(v6a) == "2001:db8:1103:7116:6:0:5:2", "format_ipv6 full failed")

local v6b = ffi.new("uint8_t[16]")
assert(C.parse_ipv6_str("[2606:4700:102::1]", v6b) == true, "Compressed bracketed IPv6 failed")
assert(C.format_ipv6(v6b) == "2606:4700:102::1", "format_ipv6 compressed failed")
assert(C.is_cloudflare_ip_v6(v6b) == true, "Cloudflare IPv6 range check failed")
assert(C.is_cloudflare_ip_v6(v6a) == false, "Non-Cloudflare IPv6 false positive")

local v6c = ffi.new("uint8_t[16]")
assert(C.parse_ipv6_str("::ffff:162.159.198.2", v6c) == true, "IPv4-mapped IPv6 failed")
assert(v6c[10] == 0xff and v6c[11] == 0xff and v6c[12] == 162 and v6c[15] == 2, "IPv4-mapped bytes mismatch")

assert(C.parse_ipv6_str("2001::1::2") == false, "Double :: must fail")
assert(C.parse_ipv6_str("2001:db8:1:2:3:4:5:6:7") == false, "9 groups must fail")
assert(C.parse_ipv6_str("2001:gggg::1") == false, "Non-hex must fail")
assert(C.parse_ipv6_str("192.168.1.1") == false, "IPv4 must fail parse_ipv6_str")

local r6_ip, r6_port, r6_is6 = C.parse_endpoint_str("[2001:db8:1103:7116:6:0:5:2]:5690", 2632)
assert(r6_ip == "2001:db8:1103:7116:6:0:5:2" and r6_port == 5690 and r6_is6 == true, "IPv6 endpoint parse failed")
assert(C.format_endpoint(r6_ip, r6_port, r6_is6) == "[2001:db8:1103:7116:6:0:5:2]:5690", "format_endpoint v6 failed")
local r6_bare, r6_bport, r6_bis6 = C.parse_endpoint_str("2001:db8:2b::1:a29f:c682", 443)
assert(r6_bare == "2001:db8:2b::1:a29f:c682" and r6_bport == 443 and r6_bis6 == true, "Bare IPv6 endpoint failed")
local r4_ip, r4_port, r4_is6 = C.parse_endpoint_str("198.51.100.42:5690", 2632)
assert(r4_ip == "198.51.100.42" and r4_port == 5690 and r4_is6 == false, "IPv4 endpoint is_v6 flag failed")

local env6_buf = ffi.new("uint8_t[28]")
C.build_outbound_camo(7, 1, hdr, 0)
C.pack_relay_env_v6(env6_buf, 0, hdr, v6b, 443, 7)
assert(env6_buf[8] == 0x26 and env6_buf[23] == 0x01 and C.get_be16(env6_buf, 24) == 443 and env6_buf[26] == 7 and env6_buf[27] == C.ADDR_TYPE_IPV6, "pack_relay_env_v6 failed")

local pkt6 = ffi.new("uint8_t[256]")
local tlen6 = C.build_ipv6_udp_packet(pkt6, v6a, v6b, 50000, 443, lbuf, 48)
assert(tlen6 == 40 + 8 + 48, "IPv6 packet length mismatch")
assert(pkt6[0] == 0x60 and C.get_be16(pkt6, 4) == 8 + 48 and pkt6[6] == 17, "IPv6 header fields mismatch")
assert(C.calc_udp_checksum_v6(pkt6, 8, 24, 40, 8 + 48) == C.get_be16(pkt6, 46), "IPv6 UDP checksum mismatch")
print("[PASS] IPv6 Parser, Formatter, CF Ranges, 28B Envelope & IPv6/UDP Builder")

-- 7. Verify Telemetry, Welford Online Baseline & UCB1 Bandit
local w = T.welford_new()
T.welford_update(w, 100); T.welford_update(w, 110); T.welford_update(w, 90); T.welford_update(w, 100)
assert(math.abs(w.mean - 100) < 0.01, "Welford mean failed")
assert(T.welford_zscore(w, 160) > 2.5, "Welford z-score failed")

T.bandit_reward(7, 0.9)
T.bandit_reward(10, 0.2)
local picked = T.pick_smart_mask({7, 10, 4, 5}, nil)
assert(picked == 4 or picked == 5, "UCB1 should explore untried arms first")

T.enter_phase(T.PHASE_HANDSHAKE)
T.enter_phase(T.PHASE_MIGRATION)
T.enter_phase(T.PHASE_DIRECT_1RTT)
local cause, domain = T.attribute_and_discover()
assert(type(cause) == "string" and type(domain) == "string", "Attribution failed")

-- 8. Verify Digital Twin, Sandbox Security, Server Contract Rejection & Auto-Rollback
assert(T.E2E_SYSTEM_MODEL.server_contract.outbound_env_v4 == 16, "E2E contract mismatch")
local ok_bad1, err1 = T.activate_evolved_policy("return function(ctx) os.execute('calc') end", false)
assert(not ok_bad1 and err1:match("forbidden"), "Sandbox must reject os.execute")
local ok_bad2, err2 = T.activate_evolved_policy("return function(ctx) return { action = 'DIVERSE_SWITCH', stall_ms = 100 } end", false)
assert(not ok_bad2 and err2 == "contract_stall_bounds", "Digital Twin must reject unsafe stall_ms")
local ok_good = T.synthesize_policy_from_features()
assert(ok_good == true, "Valid synthesized policy failed")
assert(T.on_policy_stall() == false, "1st stall should not rollback yet")
assert(T.on_policy_stall() == true, "2nd stall must trigger Auto-Rollback")
local has_pol, rollbacks = T.get_policy_stats()
assert(has_pol == false and rollbacks >= 1, "Rollback state mismatch")
os.remove("evolved_policy.lua")
print("[PASS] Digital Twin, Sandbox Security & Auto-Rollback")

T.stat_attempt(7)
T.record("migration_triggered", 50000, 7, "Test OK", 7500.0)
T.stat_migrated(7, 7500.0, true)
T.bandit_sustain_reward(7, 500.0)
local audit_ok = T.analyze_anomalies()
assert(audit_ok.health_score >= 90, "BiDi 7.5s healthy migration should score >= 90, got " .. audit_ok.health_score)
assert(#audit_ok.anomalies == 0, "Healthy session should have 0 anomalies")

-- Verify Idle vs Throttled Path Quality Detector
T.reset_path_monitor()
local sim_t = T.now_ms()
for sec = 1, 11 do
    local base_t = sim_t + sec * 1100
    -- Idle: tiny TX (2 pkts x 60B) + tiny RX (2 pkts x 60B) -> must NOT trigger throttling
    T.observe_tx_pkt(60, base_t); T.observe_tx_pkt(60, base_t + 50)
    T.observe_rx_pkt(60, base_t + 100); T.observe_rx_pkt(60, base_t + 1150)
end
assert(T.is_path_throttled() == false, "Idle traffic must not trigger path throttling")

T.reset_path_monitor()
sim_t = T.now_ms()
for sec = 1, 11 do
    local base_t = sim_t + sec * 1100
    -- Choked path: 20x 1350B TX (~27 KB/s) with only 2x 50B RX (~0.1 KB/s)
    for k = 1, 20 do T.observe_tx_pkt(1350, base_t + k * 10) end
    T.observe_rx_pkt(50, base_t + 500)
    T.observe_rx_pkt(50, base_t + 1150)
end
local is_thr, thr_streak = T.is_path_throttled()
assert(is_thr == true and thr_streak >= 10, "Choked download path must trigger throttling detector")
T.reset_path_monitor()
-- Verify AI Adaptive Grace (1.0s - 5.0s) & brain_state.json persistence
assert(T.get_adaptive_grace_ms("[2606:4700:d1::bc72:6085]:1070", "wireguard") == 1000, "WG default grace should be 1000ms")
assert(T.get_adaptive_grace_ms("[2606:4700:103::2]:8443", "masque") == 3500, "MASQUE default grace should be 3500ms")
assert(T.report_grace_outcome("[2606:4700:103::2]:8443", "masque", true) == 3000, "MASQUE grace should tune down to 3000ms")
assert(T.report_grace_outcome("[2606:4700:103::2]:8443", "masque", false) == 4000, "MASQUE grace should tune up to 4000ms on stall")
T.save_mask_memory()
T.load_mask_memory()
assert(T.get_adaptive_grace_ms("[2606:4700:103::2]:8443", "masque") == 4000, "Adaptive grace must persist in brain_state.json")
os.remove("brain_state.json")
T.init_session_log("test_session.log")
T.session_meta.engine_mode = "masque"
T.session_meta.warp_auto_setup = true
T.log_line("[TEST] Unified logger verification")
assert(T.flush_json("test_telemetry.json", true) == true)
T.close_session_log()
os.remove("test_telemetry.json")
os.remove("test_session.log")
print("[PASS] Self-Learning Brain (Welford + UCB1 + Flight Recorder)")
print("\nALL 7 SUITE CHECKS PASSED!")
