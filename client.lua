-- client.lua: Windows Layer 3 Kernel Network Engine via WinDivert 2.2.2 FFI
-- Dedicated QUIC / MASQUE Handshake Migration Engine for Cloudflare WARP (Official Client + Direct 1-RTT).
-- Standalone execution: luajit.exe client.lua (next to WinDivert.dll and WinDivert64.sys, Run as Admin).

local ffi = require("ffi")
local bit = require("bit")
local C = require("common")
local T = require("telemetry")

local band, bor = bit.band, bit.bor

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
    } WINDIVERT_ADDRESS;

    typedef struct {
        uint16_t EventType;
        uint16_t _pad;
        union {
            struct {
                int32_t  bKeyDown;
                uint16_t wRepeatCount;
                uint16_t wVirtualKeyCode;
                uint16_t wVirtualScanCode;
                uint16_t UnicodeChar;
                uint32_t dwControlKeyState;
            } KeyEvent;
            uint8_t Raw[16];
        } Event;
    } WME_INPUT_RECORD;

    void*    WinDivertOpen(const char *filter, int layer, int16_t priority, uint64_t flags);
    int      WinDivertRecv(void *handle, void *pPacket, uint32_t packetLen, uint32_t *pRecvLen, WINDIVERT_ADDRESS *pAddr);
    int      WinDivertSend(void *handle, const void *pPacket, uint32_t packetLen, uint32_t *pSendLen, const WINDIVERT_ADDRESS *pAddr);
    int      WinDivertShutdown(void *handle, int how);
    int      WinDivertClose(void *handle);
    int      WinDivertHelperCalcChecksums(void *pPacket, uint32_t packetLen, WINDIVERT_ADDRESS *pAddr, uint64_t flags);
    int      WinDivertHelperCompileFilter(const char *filter, int layer, char *object, uint32_t objLen, const char **errorStr, uint32_t *errorPos);

    typedef struct {
        uint16_t sin_family;
        uint16_t sin_port;
        uint8_t  sin_addr[4];
        uint8_t  sin_zero[8];
    } WME_SOCKADDR_IN;

    typedef struct {
        uint16_t sin6_family;
        uint16_t sin6_port;
        uint32_t sin6_flowinfo;
        uint8_t  sin6_addr[16];
        uint32_t sin6_scope_id;
    } WME_SOCKADDR_IN6;

    typedef struct { uint8_t data[512]; } WME_WSADATA;

    int       WSAStartup(uint16_t wVersionRequested, WME_WSADATA *lpWSAData);
    uintptr_t socket(int af, int type, int protocol);
    int       connect(uintptr_t s, const void *name, int namelen);
    int       getsockname(uintptr_t s, void *name, int *namelen);
    int       closesocket(uintptr_t s);
    uint32_t  GetBestInterfaceEx(const void *pDestAddr, uint32_t *pdwBestIfIndex);

    void*    GetStdHandle(uint32_t nStdHandle);
    int      PeekConsoleInputA(void *hConsoleInput, WME_INPUT_RECORD *lpBuffer, uint32_t nLength, uint32_t *lpNumberOfEventsRead);
    int      ReadConsoleInputA(void *hConsoleInput, WME_INPUT_RECORD *lpBuffer, uint32_t nLength, uint32_t *lpNumberOfEventsRead);
    int      GetConsoleMode(void *hConsoleHandle, uint32_t *lpMode);
    int      SetConsoleMode(void *hConsoleHandle, uint32_t dwMode);
    int      FlushConsoleInputBuffer(void *hConsoleInput);
    uint32_t GetLastError(void);
    void     Sleep(uint32_t dwMilliseconds);

    typedef struct {
        uint32_t nLength;
        void    *lpSecurityDescriptor;
        int32_t  bInheritHandle;
    } WME_SECURITY_ATTRIBUTES;

    typedef struct {
        uint32_t    cb;
        const char *lpReserved;
        const char *lpDesktop;
        const char *lpTitle;
        uint32_t    dwX;
        uint32_t    dwY;
        uint32_t    dwXSize;
        uint32_t    dwYSize;
        uint32_t    dwXCountChars;
        uint32_t    dwYCountChars;
        uint32_t    dwFillAttribute;
        uint32_t    dwFlags;
        uint16_t    wShowWindow;
        uint16_t    cbReserved2;
        uint8_t    *lpReserved2;
        void       *hStdInput;
        void       *hStdOutput;
        void       *hStdError;
    } WME_STARTUPINFOA;

    typedef struct {
        void    *hProcess;
        void    *hThread;
        uint32_t dwProcessId;
        uint32_t dwThreadId;
    } WME_PROCESS_INFORMATION;

    int CreatePipe(void **hReadPipe, void **hWritePipe, WME_SECURITY_ATTRIBUTES *lpPipeAttributes, uint32_t nSize);
    int SetHandleInformation(void *hObject, uint32_t dwMask, uint32_t dwFlags);
    int CreateProcessA(const char *lpApplicationName, char *lpCommandLine, void *lpProcessAttributes, void *lpThreadAttributes, int bInheritHandles, uint32_t dwCreationFlags, void *lpEnvironment, const char *lpCurrentDirectory, WME_STARTUPINFOA *lpStartupInfo, WME_PROCESS_INFORMATION *lpProcessInformation);
    int PeekNamedPipe(void *hNamedPipe, void *lpBuffer, uint32_t nBufferSize, uint32_t *lpBytesRead, uint32_t *lpTotalBytesAvail, uint32_t *lpBytesLeftThisMessage);
    int ReadFile(void *hFile, void *lpBuffer, uint32_t nNumberOfBytesToRead, uint32_t *lpNumberOfBytesRead, void *lpOverlapped);
    int TerminateProcess(void *hProcess, uint32_t uExitCode);
    int CloseHandle(void *hObject);
]]

local wd    = ffi.load("WinDivert")
local ws2   = ffi.load("ws2_32")
local iphlp = ffi.load("iphlpapi")
local INVALID_HANDLE   = ffi.cast("void*", ffi.cast("intptr_t", -1))
local INVALID_SOCKET   = ffi.cast("uintptr_t", -1)
local STD_INPUT_HANDLE = 0xFFFFFFF6 -- (DWORD)-10
local WIN_AF_INET      = 2
local WIN_AF_INET6     = 23

local function htons_win(v)
    return bor(bit.lshift(band(v, 0xFF), 8), band(bit.rshift(v, 8), 0xFF))
end

local function set_addr_ifidx(addr, if_idx, sub_if_idx)
    local u32 = ffi.cast("uint32_t*", addr.Reserved3)
    u32[0] = if_idx or 0
    u32[1] = sub_if_idx or 0
end

local function get_addr_ifidx(addr)
    local u32 = ffi.cast("const uint32_t*", addr.Reserved3)
    return u32[0], u32[1]
end

local wsa_started = false
local function resolve_local_route(dst_ip_bytes, dst_port, is_v6)
    if not wsa_started then
        local wsa = ffi.new("WME_WSADATA")
        if ws2.WSAStartup(0x0202, wsa) == 0 then
            wsa_started = true
        end
    end
    local out_ip  = ffi.new(is_v6 and "uint8_t[16]" or "uint8_t[4]")
    local best_if = ffi.new("uint32_t[1]")
    local af      = is_v6 and WIN_AF_INET6 or WIN_AF_INET
    local sa_sz   = is_v6 and ffi.sizeof("WME_SOCKADDR_IN6") or ffi.sizeof("WME_SOCKADDR_IN")
    local dst_sa, local_sa
    if is_v6 then
        dst_sa = ffi.new("WME_SOCKADDR_IN6")
        dst_sa.sin6_family = WIN_AF_INET6
        dst_sa.sin6_port   = htons_win(dst_port)
        ffi.copy(dst_sa.sin6_addr, dst_ip_bytes, 16)
        local_sa = ffi.new("WME_SOCKADDR_IN6")
    else
        dst_sa = ffi.new("WME_SOCKADDR_IN")
        dst_sa.sin_family = WIN_AF_INET
        dst_sa.sin_port   = htons_win(dst_port)
        ffi.copy(dst_sa.sin_addr, dst_ip_bytes, 4)
        local_sa = ffi.new("WME_SOCKADDR_IN")
    end

    iphlp.GetBestInterfaceEx(dst_sa, best_if)

    local s = ws2.socket(af, 2, 17)
    if s == INVALID_SOCKET then
        return false, out_ip, best_if[0]
    end
    local ok = false
    if ws2.connect(s, dst_sa, sa_sz) == 0 then
        local namelen = ffi.new("int[1]", sa_sz)
        if ws2.getsockname(s, local_sa, namelen) == 0 then
            if is_v6 then
                ffi.copy(out_ip, local_sa.sin6_addr, 16)
            else
                ffi.copy(out_ip, local_sa.sin_addr, 4)
            end
            ok = true
        end
    end
    ws2.closesocket(s)
    return ok, out_ip, best_if[0]
end

local function ts_prefix()
    return os.date("[%H:%M:%S]")
end

-- Minimal config.json persistence
local CONFIG_FILE = "config.json"
local function load_config()
    local f = io.open(CONFIG_FILE, "r")
    if not f then return {} end
    local s = f:read("*a"); f:close()
    local ip = s:match('"relay_ip"%s*:%s*"([^"]+)"')
    local port = tonumber(s:match('"relay_port"%s*:%s*(%d+)'))
    local t_ip = s:match('"target_ip"%s*:%s*"([^"]+)"')
    local t_port = tonumber(s:match('"target_port"%s*:%s*(%d+)'))
    local m_ip = s:match('"masque_target_ip"%s*:%s*"([^"]+)"')
    local m_port = tonumber(s:match('"masque_target_port"%s*:%s*(%d+)'))
    local w_ip = s:match('"wg_target_ip"%s*:%s*"([^"]+)"')
    local w_port = tonumber(s:match('"wg_target_port"%s*:%s*(%d+)'))
    if ip then ip = ip:gsub("^%[", ""):gsub("%]$", "") end
    if t_ip then t_ip = t_ip:gsub("^%[", ""):gsub("%]$", "") end
    if m_ip then m_ip = m_ip:gsub("^%[", ""):gsub("%]$", "") end
    if w_ip then w_ip = w_ip:gsub("^%[", ""):gsub("%]$", "") end
    local proto = tonumber(s:match('"proto_id"%s*:%s*(%d+)'))
    local t_mtu = tonumber(s:match('"tunnel_mtu"%s*:%s*(%d+)'))
    if t_mtu then t_mtu = math.max(1280, math.min(1380, t_mtu)) end
    local w_mode = s:match('"warp_mode"%s*:%s*"([^"]+)"')
    local e_mode = s:match('"engine_mode"%s*:%s*"([^"]+)"')
    local w_cfg = s:match('"warp_configured"%s*:%s*(%a+)')
    local w_ac  = s:match('"warp_auto_connect"%s*:%s*(%a+)')
    return {
        relay_ip = ip,
        relay_port = port,
        target_ip = t_ip,
        target_port = t_port,
        masque_target_ip = m_ip,
        masque_target_port = m_port,
        wg_target_ip = w_ip,
        wg_target_port = w_port,
        proto_id = proto,
        tunnel_mtu = t_mtu or 1280,
        warp_mode = w_mode,
        engine_mode = (e_mode == "wireguard") and "wireguard" or "masque",
        warp_configured = (w_cfg == "true"),
        warp_auto_connect = (w_ac == "true"),
    }
end

local function save_config(c)
    local f = io.open(CONFIG_FILE, "w")
    if not f then return end
    f:write(string.format(
        '{\n  "engine_mode": "%s",\n  "relay_ip": "%s",\n  "relay_port": %d,\n  "target_ip": "%s",\n  "target_port": %d,\n  "masque_target_ip": "%s",\n  "masque_target_port": %d,\n  "wg_target_ip": "%s",\n  "wg_target_port": %d,\n  "proto_id": %d,\n  "tunnel_mtu": %d,\n  "warp_mode": "%s",\n  "warp_configured": %s,\n  "warp_auto_connect": %s\n}\n',
        c.engine_mode or "masque",
        c.relay_ip, c.relay_port,
        c.target_ip or C.WARP_DEFAULT_IP, c.target_port or C.WARP_DEFAULT_PORT,
        c.masque_target_ip or C.WARP_DEFAULT_IP, c.masque_target_port or C.WARP_DEFAULT_PORT,
        c.wg_target_ip or C.WG_DEFAULT_IP, c.wg_target_port or C.WG_DEFAULT_PORT,
        c.proto_id or 7, c.tunnel_mtu or 1280, c.warp_mode or "manual",
        tostring(c.warp_configured == true), tostring(c.warp_auto_connect == true)
    ))
    f:close()
end

local function log_msg(fmt, ...)
    local msg = select("#", ...) > 0 and string.format(fmt, ...) or fmt
    T.log_line(msg)
end

-- Preallocated Zero-Allocation Hot-Path Buffers
local pkt_buf   = ffi.new("uint8_t[65535]")
local mod_buf   = ffi.new("uint8_t[65535]")
local lead_buf  = ffi.new("uint8_t[1500]")
local raw_buf   = ffi.new("uint8_t[1600]")
local camo_hdr  = ffi.new("uint8_t[8]")
local zero_ip   = ffi.new("uint8_t[4]")
local addr_in   = ffi.new("WINDIVERT_ADDRESS")
local addr_tmp  = ffi.new("WINDIVERT_ADDRESS")
local recv_len  = ffi.new("uint32_t[1]")
local send_len  = ffi.new("uint32_t[1]")
local quic_kinds = ffi.new("uint8_t[16]")
local quic_bytes = ffi.new("uint8_t[16]")
local con_rec   = ffi.new("WME_INPUT_RECORD[8]")
local con_read  = ffi.new("uint32_t[1]")

local function build_engine_filter(target_ip_str, target_port, target_is_v6, relay_ip_str, relay_port, relay_is_v6, is_wg)
    local ip_dst_v4 = target_is_v6
        and "((ip.DstAddr >= 162.159.192.0 and ip.DstAddr <= 162.159.203.255) or (ip.DstAddr >= 188.114.96.0 and ip.DstAddr <= 188.114.99.255))"
        or  string.format("((ip.DstAddr >= 162.159.192.0 and ip.DstAddr <= 162.159.203.255) or (ip.DstAddr >= 188.114.96.0 and ip.DstAddr <= 188.114.99.255) or ip.DstAddr == %s)", target_ip_str)
    local ip_dst_v6 = target_is_v6
        and string.format("((ipv6.DstAddr >= 2606:4700:100:: and ipv6.DstAddr <= 2606:4700:103:ffff:ffff:ffff:ffff:ffff) or (ipv6.DstAddr >= 2606:4700:d0:: and ipv6.DstAddr <= 2606:4700:d1:ffff:ffff:ffff:ffff:ffff) or ipv6.DstAddr == %s)", target_ip_str)
        or  "((ipv6.DstAddr >= 2606:4700:100:: and ipv6.DstAddr <= 2606:4700:103:ffff:ffff:ffff:ffff:ffff) or (ipv6.DstAddr >= 2606:4700:d0:: and ipv6.DstAddr <= 2606:4700:d1:ffff:ffff:ffff:ffff:ffff))"

    local ip_src_v4 = ip_dst_v4:gsub("ip%.DstAddr", "ip.SrcAddr")
    local ip_src_v6 = ip_dst_v6:gsub("ipv6%.DstAddr", "ipv6.SrcAddr")

    local p_dst
    if is_wg then
        p_dst = string.format(
            "(udp.DstPort == 2408 or udp.DstPort == 500 or udp.DstPort == 1701 or udp.DstPort == 4500 or " ..
            "udp.DstPort == 443 or udp.DstPort == 894 or udp.DstPort == 988 or udp.DstPort == 2506 or " ..
            "udp.DstPort == 4198 or udp.DstPort == %d)", target_port
        )
    else
        p_dst = string.format(
            "(udp.DstPort == 8095 or udp.DstPort == 8595 or udp.DstPort == 8642 or udp.DstPort == 8742 or " ..
            "udp.DstPort == 8854 or udp.DstPort == 8886 or udp.DstPort == 8943 or udp.DstPort == 443 or " ..
            "udp.DstPort == 500 or udp.DstPort == 1701 or udp.DstPort == 4443 or " ..
            "udp.DstPort == 4500 or udp.DstPort == 8443 or (udp.DstPort >= 5200 and udp.DstPort <= 5205) or " ..
            "udp.DstPort == 7152 or udp.DstPort == 7156 or udp.DstPort == 7284 or udp.DstPort == 7559 or " ..
            "udp.DstPort == 7815 or udp.DstPort == 9034 or udp.DstPort == 9088 or udp.DstPort == 9389 or " ..
            "udp.DstPort == 9408 or udp.DstPort == 9555 or udp.DstPort == %d)", target_port
        )
    end
    local p_src = p_dst:gsub("udp%.DstPort", "udp.SrcPort")

    local in_v4 = (not relay_is_v6)
        and string.format("((ip.SrcAddr == %s and udp.SrcPort == %d) or (%s and %s))", relay_ip_str, relay_port, ip_src_v4, p_src)
        or  string.format("(%s and %s)", ip_src_v4, p_src)
    local in_v6 = relay_is_v6
        and string.format("((ipv6.SrcAddr == %s and udp.SrcPort == %d) or (%s and %s))", relay_ip_str, relay_port, ip_src_v6, p_src)
        or  string.format("(%s and %s)", ip_src_v6, p_src)

    return string.format(
        "(outbound and ip and udp and %s and %s) or (outbound and ipv6 and udp and %s and %s) or (inbound and ip and udp and %s) or (inbound and ipv6 and udp and %s)",
        ip_dst_v4, p_dst, ip_dst_v6, p_dst, in_v4, in_v6
    )
end

local function parse_l3_udp(pkt_buf, nbytes)
    if nbytes < 28 then return false end
    local ver = band(pkt_buf[0], 0xF0)
    local is_v6, udp_off
    if ver == 0x40 then
        local ihl = band(pkt_buf[0], 0x0F) * 4
        if ihl < 20 or pkt_buf[9] ~= 17 or nbytes < ihl + 8 then return false end
        is_v6 = false
        udp_off = ihl
    elseif ver == 0x60 then
        if nbytes < 48 then return false end
        local next_hdr = pkt_buf[6]
        local off = 40
        while next_hdr == 0 or next_hdr == 43 or next_hdr == 60 do
            if off + 2 > nbytes then return false end
            local ext_len = (pkt_buf[off + 1] + 1) * 8
            next_hdr = pkt_buf[off]
            off = off + ext_len
            if off + 8 > nbytes then return false end
        end
        if next_hdr ~= 17 or nbytes < off + 8 then return false end
        is_v6 = true
        udp_off = off
    else
        return false
    end

    local src_port = C.get_be16(pkt_buf, udp_off)
    local dst_port = C.get_be16(pkt_buf, udp_off + 2)
    local udp_len  = C.get_be16(pkt_buf, udp_off + 4)
    local pay_off  = udp_off + 8
    local pay_len  = udp_len - 8
    if udp_len < 8 or nbytes < udp_off + udp_len then return false end
    return true, is_v6, udp_off, src_port, dst_port, udp_len, pay_off, pay_len
end

-- Poll console input non-blockingly for [Enter] (re-arm), [S] (snapshot), or Ctrl+C
local function check_console_key(hStdin)
    if ffi.C.PeekConsoleInputA(hStdin, con_rec, 8, con_read) == 0 then return nil end
    local n = con_read[0]
    if n == 0 then return nil end
    ffi.C.ReadConsoleInputA(hStdin, con_rec, n, con_read)
    for i = 0, n - 1 do
        if con_rec[i].EventType == 1 and con_rec[i].Event.KeyEvent.bKeyDown ~= 0 then
            local vk = con_rec[i].Event.KeyEvent.wVirtualKeyCode
            local ch = con_rec[i].Event.KeyEvent.UnicodeChar
            if ch == 3 or (vk == 67 and band(con_rec[i].Event.KeyEvent.dwControlKeyState, 0x000C) ~= 0) then
                return "ctrl_c"
            elseif vk == 0x0D then
                return "enter"
            elseif vk == 0x53 then -- 'S'
                return "snapshot"
            end
        end
    end
    return nil
end

-- =========================================================================
-- MODE 2: QUIC / MASQUE HANDSHAKE MIGRATION ENGINE
-- =========================================================================
local function write_l3_udp_hdr(buf, is_v6, src_ip, dst_ip, src_port, dst_port, pay_len)
    local udp_len = 8 + pay_len
    if is_v6 then
        buf[0] = 0x60; buf[1] = 0x00; buf[2] = 0x00; buf[3] = 0x00
        C.put_be16(buf, 4, udp_len)
        buf[6] = 17; buf[7] = 64
        ffi.copy(buf + 8, src_ip, 16)
        ffi.copy(buf + 24, dst_ip, 16)
        C.put_be16(buf, 40, src_port)
        C.put_be16(buf, 42, dst_port)
        C.put_be16(buf, 44, udp_len)
        buf[46] = 0; buf[47] = 0
        return 48
    else
        buf[0] = 0x45; buf[1] = 0x00
        C.put_be16(buf, 2, 20 + udp_len)
        buf[4] = 0x12; buf[5] = 0x34
        buf[6] = 0x40; buf[7] = 0x00
        buf[8] = 64;   buf[9] = 17
        buf[10] = 0;   buf[11] = 0
        ffi.copy(buf + 12, src_ip, 4)
        ffi.copy(buf + 16, dst_ip, 4)
        C.put_be16(buf, 20, src_port)
        C.put_be16(buf, 22, dst_port)
        C.put_be16(buf, 24, udp_len)
        buf[26] = 0; buf[27] = 0
        return 28
    end
end

local function start_warp_watcher(warp_cli_bin)
    if not warp_cli_bin or warp_cli_bin == "" then return { active = false } end
    local sa = ffi.new("WME_SECURITY_ATTRIBUTES")
    sa.nLength = ffi.sizeof("WME_SECURITY_ATTRIBUTES")
    sa.lpSecurityDescriptor = nil
    sa.bInheritHandle = 1

    local hRead  = ffi.new("void*[1]")
    local hWrite = ffi.new("void*[1]")
    if ffi.C.CreatePipe(hRead, hWrite, sa, 0) == 0 then
        return { active = false }
    end
    ffi.C.SetHandleInformation(hRead[0], 1, 0) -- HANDLE_FLAG_INHERIT = 1 (parent read end not inherited)

    local si = ffi.new("WME_STARTUPINFOA")
    si.cb = ffi.sizeof("WME_STARTUPINFOA")
    si.dwFlags = 0x00000100 -- STARTF_USESTDHANDLES
    si.hStdInput  = nil
    si.hStdOutput = hWrite[0]
    si.hStdError  = hWrite[0]

    local pi = ffi.new("WME_PROCESS_INFORMATION")
    local cmd_str = string.format('"%s" --listen --json status', warp_cli_bin)
    local cmd_buf = ffi.new("char[?]", #cmd_str + 1, cmd_str)

    local ok = ffi.C.CreateProcessA(nil, cmd_buf, nil, nil, 1, 0x08000000, nil, nil, si, pi) -- CREATE_NO_WINDOW
    ffi.C.CloseHandle(hWrite[0])
    if ok == 0 then
        ffi.C.CloseHandle(hRead[0])
        return { active = false }
    end
    ffi.C.CloseHandle(pi.hThread)
    return {
        active      = true,
        hRead       = hRead[0],
        hProcess    = pi.hProcess,
        buf         = "",
        last_status = nil,
        read_buf    = ffi.new("uint8_t[4096]"),
        avail       = ffi.new("uint32_t[1]"),
        nread       = ffi.new("uint32_t[1]"),
    }
end

local function poll_warp_watcher(w)
    if not w or not w.active then return nil end
    if ffi.C.PeekNamedPipe(w.hRead, nil, 0, nil, w.avail, nil) == 0 then
        w.active = false
        return "ERROR"
    end
    local latest = nil
    while w.avail[0] > 0 do
        local to_read = math.min(w.avail[0], 4096)
        if ffi.C.ReadFile(w.hRead, w.read_buf, to_read, w.nread, nil) == 0 or w.nread[0] == 0 then
            w.active = false
            return latest or "ERROR"
        end
        w.buf = w.buf .. ffi.string(w.read_buf, w.nread[0])
        while true do
            local nl = w.buf:find("\n", 1, true)
            if not nl then break end
            local line = w.buf:sub(1, nl - 1)
            w.buf = w.buf:sub(nl + 1)
            local st = line:match('"status"%s*:%s*"([^"]+)"')
            if st then
                latest = st
                w.last_status = st
            end
        end
        if ffi.C.PeekNamedPipe(w.hRead, nil, 0, nil, w.avail, nil) == 0 then
            w.active = false
            break
        end
    end
    return latest
end

local function stop_warp_watcher(w)
    if not w then return end
    if w.hProcess then
        ffi.C.TerminateProcess(w.hProcess, 0)
        ffi.C.CloseHandle(w.hProcess)
        w.hProcess = nil
    end
    if w.hRead then
        ffi.C.CloseHandle(w.hRead)
        w.hRead = nil
    end
    w.active = false
end

local function is_cf_endpoint(ip_ptr, port, is_v6, target_is_v6, target_ip_bytes, target_port, is_wg)
    local ip_ok
    if is_v6 then
        ip_ok = C.is_cloudflare_ip_v6(ip_ptr)
            or (target_is_v6 and C.bytes_equal(ip_ptr, target_ip_bytes, 16))
    else
        ip_ok = C.is_cloudflare_ip_v4(ip_ptr[0], ip_ptr[1], ip_ptr[2])
            or (not target_is_v6 and C.bytes_equal(ip_ptr, target_ip_bytes, 4))
    end
    if not ip_ok then return false end
    return (is_wg and C.is_cloudflare_wg_port(port) or C.is_cloudflare_port(port)) or (port == target_port)
end

local function run_engine(cfg)
    local is_wg = (cfg.engine_mode == "wireguard")
    local def_ip = is_wg and C.WG_DEFAULT_IP or C.WARP_DEFAULT_IP
    local target_is_v6 = C.is_ipv6_str(cfg.target_ip)
    local target_ip_bytes = ffi.new(target_is_v6 and "uint8_t[16]" or "uint8_t[4]")
    if target_is_v6 then
        if not C.parse_ipv6_str(cfg.target_ip, target_ip_bytes) then
            target_is_v6 = false
            target_ip_bytes = ffi.new("uint8_t[4]")
            C.parse_ipv4_str(def_ip, target_ip_bytes)
        end
    elseif not C.parse_ipv4_str(cfg.target_ip, target_ip_bytes) then
        C.parse_ipv4_str(def_ip, target_ip_bytes)
    end

    local relay_is_v6 = C.is_ipv6_str(cfg.relay_ip)
    local relay_ip_bytes = ffi.new(relay_is_v6 and "uint8_t[16]" or "uint8_t[4]")
    local relay_ok = relay_is_v6 and C.parse_ipv6_str(cfg.relay_ip, relay_ip_bytes) or C.parse_ipv4_str(cfg.relay_ip, relay_ip_bytes)
    if not relay_ok then
        print("[ERROR] Invalid relay IP: " .. tostring(cfg.relay_ip))
        return
    end

    local route_ok, local_relay_ip, relay_if_idx = resolve_local_route(relay_ip_bytes, cfg.relay_port, relay_is_v6)
    local relay_ep_str  = C.format_endpoint(cfg.relay_ip, cfg.relay_port, relay_is_v6)
    local target_ep_str = C.format_endpoint(cfg.target_ip, cfg.target_port, target_is_v6)

    local filter = build_engine_filter(cfg.target_ip, cfg.target_port, target_is_v6, cfg.relay_ip, cfg.relay_port, relay_is_v6, is_wg)
    T.init_session_log("wme_session.log")
    T.session_meta.engine_mode     = is_wg and "wireguard" or "masque"
    T.session_meta.relay_endpoint  = relay_ep_str
    T.session_meta.target_endpoint = target_ep_str
    T.session_meta.warp_auto_setup = cfg.warp_auto_setup == true
    T.session_meta.warp_mode       = cfg.warp_mode or "manual"
    T.session_meta.migration_rule  = "Official WARP Connected-Driven (AI Grace 1.0s-5.0s, Rekeys Direct)"

    log_msg("=========================================================================")
    log_msg("  %s (LuaJIT 2.1 + FFI Zero-Alloc)", is_wg and "WinDivert WireGuard / WARP Engine" or "WinDivert QUIC / MASQUE Engine")
    log_msg("=========================================================================")
    log_msg("  Relay Server   : %s (%s)", relay_ep_str, relay_is_v6 and "IPv6" or "IPv4")
    log_msg("  WARP Target    : %s (%s)", target_ep_str, target_is_v6 and "IPv6" or "IPv4")
    log_msg("  WARP Mode      : %s%s", cfg.warp_mode or "manual", cfg.warp_auto_setup and " (Auto-Configured)" or "")
    log_msg("  Initial Mask   : %s", C.format_protocol_label(cfg.proto_id))
    log_msg("  Route Mode     : %s + Dual-Stack IPv4/IPv6", T.session_meta.migration_rule)
    log_msg("  Unified Logs   : Console + wme_session.log + ai_report.json")
    log_msg("  Controls       : [ENTER] Re-Arm Relay | [S] Save AI Report | [Ctrl+C] Exit")
    log_msg("=========================================================================\n")
    if not route_ok then
        local rmsg = string.format("No local %s route to Relay %s detected", relay_is_v6 and "IPv6" or "IPv4", relay_ep_str)
        log_msg("[WARN] %s (cross-family translation requires local %s).", rmsg, relay_is_v6 and "IPv6" or "IPv4")
        T.record_error("route_check", rmsg)
    end

    local warp_watcher = start_warp_watcher(cfg.warp_cli_bin)
    if not warp_watcher.active then
        log_msg("[ERROR] Could not start Official WARP status watcher (warp-cli --listen --json status).")
        T.record_error("warp_watcher", "Failed to start warp-cli --listen --json status")
        T.flush_json("ai_report.json")
        T.close_session_log()
        return
    end
    log_msg("[*] Official WARP status watcher active (warp-cli --listen --json status).")
    local warp_connected = false
    local warp_migrated  = false
    local pending_mig_at = nil
    local grace_reported = false

    local handle = wd.WinDivertOpen(filter, 0, 0, 0)
    if handle == INVALID_HANDLE then
        local err = ffi.C.GetLastError()
        log_msg("[ERROR] WinDivertOpen failed (err=%d). Run as Administrator with WinDivert.dll/sys.", err)
        T.record_error("WinDivertOpen", "err=" .. err)
        T.flush_json("ai_report.json")
        stop_warp_watcher(warp_watcher)
        T.close_session_log()
        return
    end
    log_msg("[*] WinDivert handle active. Waiting for WARP %s packets...", is_wg and "WireGuard" or "QUIC")
    if cfg.warp_auto_connect and cfg.warp_cli_bin then
        log_msg("[*] Auto-connecting Official Cloudflare WARP client...")
        os.execute(string.format('start "" /B "%s" connect >nul 2>&1', cfg.warp_cli_bin))
    end

    T.load_mask_memory()
    T.load_evolved_policy()
    local hStdin = ffi.C.GetStdHandle(STD_INPUT_HANDLE)
    local old_mode = ffi.new("uint32_t[1]")
    ffi.C.GetConsoleMode(hStdin, old_mode)
    ffi.C.SetConsoleMode(hStdin, band(old_mode[0], bit.bnot(0x0018))) -- Disable mouse/window events
    local sessions = {} -- src_port -> { target_ip, target_port, proto_id, migrated, short_1rtt, srv_hs, warmup_done, start_ms }
    local relay_locked = false
    local active_proto_id = cfg.proto_id
    local last_auto_id = nil
    local out_seq = 1
    local out_count, in_count = 0, 0
    local stall_tx_since_rx = 0
    local stall_tx_start_ms = 0
    local lock_time_ms = 0
    local last_direct_rx_ms = 0
    local rx_at_lock = 0
    local active_port = 0
    local loop_tick = 0
    local consecutive_stalls = 0
    local hs_no_reply_cnt = 0
    local hb_last_ms = T.now_ms()
    local hb_last_tx_b, hb_last_rx_b = 0, 0
    local hb_flush_cnt = 0
    local last_warp_reconnect_ms = 0

    local function rearm_relay_state(reason_lbl)
        warp_connected = false
        warp_migrated  = false
        pending_mig_at = nil
        relay_locked   = false
        stall_tx_since_rx = 0
        sessions = {}
        T.enter_phase(T.PHASE_HANDSHAKE)
        if reason_lbl then
            T.record("relay_rearmed", 0, 0, reason_lbl)
        end
    end

    local primary_ep = target_ep_str

    local function handle_stall_heal(port, proto_id, reason)
        local ep = T.live.active_endpoint
        if ep ~= "" and ep ~= primary_ep then
            local port_cooled = T.ep_mark_stalled(ep, 60000, active_port)
            log_msg("%s [AI ENDPOINT GUARD] Cooling down stalled %s for 60s", ts_prefix(), ep)
            if port_cooled then
                log_msg("%s [AI PORT GUARD] Port %d stalled >=2x -> Cooling down for 120s", ts_prefix(), active_port)
            end
        end
        local zero_rx_stall = (T.live.direct_rx_pkts == rx_at_lock)
        if zero_rx_stall then
            T.report_grace_outcome(target_ep_str, cfg.engine_mode, false)
        end
        T.enter_phase(T.PHASE_AUTO_REARM)
        T.stat_stall(proto_id)
        if T.on_policy_stall() then
            log_msg("%s [AUTO-ROLLBACK] Evolved policy reverted (<1ms)", ts_prefix())
        end
        local attr, domain, pat = T.attribute_and_discover()
        if T.check_regime_change() then
            log_msg("%s [AI REGIME CHANGE] Multi-path degradation in <30s (%s | %s)", ts_prefix(), domain, attr)
            if T.synthesize_policy_from_features() then
                log_msg("%s [AI POLICY SYNTH] Generated & contract-verified evolved_policy.lua", ts_prefix())
            end
        end
        T.record("stall_detected", port, proto_id, reason .. " | " .. domain .. " | " .. attr .. (pat and (" | " .. pat) or ""))
        T.flush_json("ai_report.json")
        rearm_relay_state(nil)
        T.reset_path_monitor()
        hb_last_ms = T.now_ms()
        hb_last_tx_b = T.live.direct_tx_bytes
        hb_last_rx_b = T.live.direct_rx_bytes

        consecutive_stalls = consecutive_stalls + 1
        if cfg.proto_id == 0 then
            active_proto_id = T.pick_smart_mask(C.MASQUE_TIER1_PROTO_IDS, proto_id)
            last_auto_id = active_proto_id
            log_msg("%s [AI SMART MASK] Rotating to Mask %s", ts_prefix(), C.format_protocol_label(active_proto_id))
        elseif consecutive_stalls >= 2 or zero_rx_stall then
            active_proto_id = T.pick_smart_mask(C.MASQUE_TIER1_PROTO_IDS, proto_id)
            log_msg("%s [AI AUTO-ESCALATE] Mask %d stalled -> Switching to Mask %s",
                ts_prefix(), proto_id, C.format_protocol_label(active_proto_id))
        end
        if cfg.warp_auto_connect and cfg.warp_cli_bin and (consecutive_stalls >= 2 or zero_rx_stall) and (hb_last_ms - last_warp_reconnect_ms) >= 12000 then
            last_warp_reconnect_ms = hb_last_ms
            consecutive_stalls = 0
            log_msg("%s [AI SMART RECONNECT] Reconnecting WARP for fresh 5-tuple...", ts_prefix())
            os.execute(string.format('start "" /B cmd /c ""%s" disconnect >nul 2>&1 & timeout /t 1 /nobreak >nul & "%s" connect >nul 2>&1"',
                cfg.warp_cli_bin, cfg.warp_cli_bin))
        elseif consecutive_stalls >= 2 and cfg.proto_id ~= 0 then
            consecutive_stalls = 0
        end
    end

    local function send_pkt(buf, len, addr, tag)
        if wd.WinDivertSend(handle, buf, len, send_len, addr) == 0 then
            local err = ffi.C.GetLastError()
            log_msg("%s [WARN] WinDivertSend(%s, len=%d, v6=%d, out=%d) failed err=%d",
                ts_prefix(), tag or "?", len, addr.IPv6, addr.Outbound, err)
            T.record_error("WinDivertSend", string.format("%s len=%d err=%d", tag or "?", len, err))
            return false
        end
        return true
    end

    local function send_relay_warmup(src_ip_ptr, src_is_v6, src_port, proto_id, base_addr)
        local use_src = src_ip_ptr
        local use_if = nil
        if src_is_v6 ~= relay_is_v6 then
            if not route_ok then
                route_ok, local_relay_ip, relay_if_idx = resolve_local_route(relay_ip_bytes, cfg.relay_port, relay_is_v6)
                if not route_ok then return end
            end
            use_src = local_relay_ip
            use_if  = relay_if_idx
        end
        local pinfo = C.get_protocol_by_id(proto_id)
        log_msg("%s [WARMUP] Client :%d -> 2x 48B Lead-In to Relay [%d:%s]", ts_prefix(), src_port, pinfo.id, pinfo.key)
        T.record("warmup_sent", src_port, proto_id, pinfo.key)
        for i = 1, 2 do
            C.build_outbound_camo(proto_id, i, camo_hdr, 0)
            C.pack_relay_env_v4(lead_buf, 0, camo_hdr, zero_ip, 0, proto_id)
            C.fill_bytes(lead_buf, 16, 32)
            local total = relay_is_v6
                and C.build_ipv6_udp_packet(raw_buf, use_src, relay_ip_bytes, src_port, cfg.relay_port, lead_buf, 48)
                or  C.build_ipv4_udp_packet(raw_buf, use_src, relay_ip_bytes, src_port, cfg.relay_port, lead_buf, 48)
            ffi.copy(addr_tmp, base_addr, ffi.sizeof("WINDIVERT_ADDRESS"))
            addr_tmp.Outbound = 1
            addr_tmp.IPv6 = relay_is_v6 and 1 or 0
            addr_tmp.IPChecksum = 0; addr_tmp.TCPChecksum = 0; addr_tmp.UDPChecksum = 0
            if use_if and use_if > 0 then set_addr_ifidx(addr_tmp, use_if, 0) end
            wd.WinDivertHelperCalcChecksums(raw_buf, total, addr_tmp, 0)
            send_pkt(raw_buf, total, addr_tmp, "warmup")
            ffi.C.Sleep(10)
        end
    end

    local last_leadin_proto = nil
    local last_leadin_cnt   = nil

    local function send_direct_lead_in(sess, src_port, base_addr)
        local dst_port = sess.target_port
        local lead_proto = (sess.proto_id == 0) and active_proto_id or sess.proto_id
        local pinfo = C.get_protocol_by_id(lead_proto)
        local dst_ep = C.format_endpoint(C.format_ip(sess.target_ip, sess.is_v6), dst_port, sess.is_v6)
        local n_pkts = T.get_adaptive_leadin_count(lead_proto, cfg.engine_mode)
        last_leadin_proto = lead_proto
        last_leadin_cnt   = n_pkts
        local sizes = { 48, 96, 144, 192, 240 }
        local sz_lbls = {}
        for i = 1, n_pkts do sz_lbls[#sz_lbls + 1] = sizes[i] .. "B" end
        log_msg("%s [LEAD-IN] Client :%d -> %dx Fake/Lead-In (%s) [%d:%s] -> Direct %s",
            ts_prefix(), src_port, n_pkts, table.concat(sz_lbls, "/"), pinfo.id, pinfo.key, dst_ep)
        T.record("lead_in_sent", src_port, lead_proto, string.format("%s (%dx)", dst_ep, n_pkts))
        local ts_now = os.time()
        for idx = 1, n_pkts do
            local sz = sizes[idx]
            C.build_lead_payload(lead_proto, sz, idx, ts_now, ts_now, lead_buf)
            local total = sess.is_v6
                and C.build_ipv6_udp_packet(raw_buf, sess.local_ip, sess.target_ip, src_port, dst_port, lead_buf, sz)
                or  C.build_ipv4_udp_packet(raw_buf, sess.local_ip, sess.target_ip, src_port, dst_port, lead_buf, sz)
            ffi.copy(addr_tmp, base_addr, ffi.sizeof("WINDIVERT_ADDRESS"))
            addr_tmp.Outbound = 1
            addr_tmp.IPv6 = sess.is_v6 and 1 or 0
            addr_tmp.IPChecksum = 0; addr_tmp.TCPChecksum = 0; addr_tmp.UDPChecksum = 0
            set_addr_ifidx(addr_tmp, sess.if_idx, sess.sub_if_idx)
            wd.WinDivertHelperCalcChecksums(raw_buf, total, addr_tmp, 0)
            send_pkt(raw_buf, total, addr_tmp, "lead_in")
            ffi.C.Sleep(10)
        end
    end

    local function complete_migration()
        if warp_migrated then return end
        warp_migrated = true
        local now_c = T.now_ms()
        local mig_cnt = 0
        local first_port, first_sess = 0, nil
        for kp, sp in pairs(sessions) do
            if not sp.migrated then
                sp.migrated = true
                sp.pending_lead_in = true
                mig_cnt = mig_cnt + 1
                local dt = now_c - (sp.start_ms or now_c)
                T.stat_migrated(sp.proto_id, dt, true)
                T.record("migration_triggered", kp, sp.proto_id, "Official WARP Connected", dt)
                if not first_sess then first_port = kp; first_sess = sp end
            end
        end
        T.enter_phase(T.PHASE_MIGRATION)
        if not relay_locked then
            relay_locked = true
            lock_time_ms = now_c
            rx_at_lock   = T.live.direct_rx_pkts
            stall_tx_since_rx = 0
            hb_last_ms   = lock_time_ms
            hb_last_tx_b = T.live.direct_tx_bytes
            hb_last_rx_b = T.live.direct_rx_bytes
            T.reset_path_monitor()
            if first_sess then
                active_port = first_sess.target_port
                T.live.active_endpoint = first_sess.ep_str
                T.ep_mark_migrated(first_sess.ep_str)
            end
            T.enter_phase(T.PHASE_DIRECT_1RTT)
            T.record("relay_locked", first_port, first_sess and first_sess.proto_id or active_proto_id, "Official WARP Connected")
        end
        log_msg("\n%s [WARP CONNECTED -> DIRECT] Official WARP Connected (%d session(s) migrated). All traffic & rekeys now Direct!",
            ts_prefix(), mig_cnt)
        T.flush_json("ai_report.json")
        T.print_diagnostic_summary()
    end

    local function apply_warp_status(st)
        if not st then return end
        if st == "ERROR" then
            log_msg("%s [WARN] warp-cli status watcher exited unexpectedly.", ts_prefix())
            T.record_error("warp_watcher", "warp-cli --listen --json status exited unexpectedly")
            return
        end
        if st == "Connected" and not warp_connected then
            warp_connected = true
            grace_reported = false
            local grace_ms = T.get_adaptive_grace_ms(target_ep_str, cfg.engine_mode)
            pending_mig_at = T.now_ms() + grace_ms
            log_msg("\n%s [WARP STATUS] Official WARP Connected -> AI Grace %.1fs (%s) before Direct...",
                ts_prefix(), grace_ms / 1000.0, is_wg and "WireGuard" or "QUIC")
        elseif (st == "Disconnected" or st == "Connecting") and not warp_migrated and (warp_connected or pending_mig_at) then
            rearm_relay_state("WARP " .. st)
            grace_reported = false
            log_msg("\n%s [WARP STATUS] Official WARP -> %s (pre-migration). Relay Re-Armed.", ts_prefix(), st)
        elseif (st == "Disconnected" or st == "Connecting") and warp_migrated then
            log_msg("%s [WARP STATUS] Official WARP -> %s (Direct Lock active — staying Direct; press [ENTER] to re-arm).", ts_prefix(), st)
        end
    end

    ffi.C.FlushConsoleInputBuffer(hStdin)
    local running = true
    while running do
        loop_tick = loop_tick + 1
        apply_warp_status(poll_warp_watcher(warp_watcher))
        if pending_mig_at and not warp_migrated and T.now_ms() >= pending_mig_at then
            pending_mig_at = nil
            complete_migration()
        end
        if band(loop_tick, 63) == 1 then
            local key = check_console_key(hStdin)
            if key == "enter" then
                if relay_locked or warp_migrated then
                    rearm_relay_state("User pressed Enter")
                    log_msg("\n%s [RELAY ARMED] Ready for next handshake migration...\n", ts_prefix())
                else
                    log_msg("\n%s [RELAY ALREADY ARMED] Ready for handshake migration.\n", ts_prefix())
                end
            elseif key == "snapshot" then
                T.flush_json("ai_report.json")
                T.print_diagnostic_summary()
                log_msg("%s [SNAPSHOT] Saved unified AI RCA bundle to ai_report.json + wme_session.log", ts_prefix())
            end
        end

        local ok = wd.WinDivertRecv(handle, pkt_buf, 65535, recv_len, addr_in)
        if ok == 0 then
            local err = ffi.C.GetLastError()
            print(string.format("[WARN] WinDivertRecv failed (err=%d)", err))
            T.record_error("WinDivertRecv", "err=" .. err)
            break
        end
        apply_warp_status(poll_warp_watcher(warp_watcher))
        if pending_mig_at and not warp_migrated and T.now_ms() >= pending_mig_at then
            pending_mig_at = nil
            complete_migration()
        end
        local nbytes = recv_len[0]
        local parsed, pkt_is_v6, udp_off, src_port, dst_port, udp_len, pay_off, pay_len = parse_l3_udp(pkt_buf, nbytes)
        if not parsed then
            wd.WinDivertSend(handle, pkt_buf, nbytes, send_len, addr_in)
            goto continue_loop
        end

        if addr_in.Outbound == 1 then
            local src_ip_ptr = pkt_buf + (pkt_is_v6 and 8 or 12)
            local dst_ip_ptr = pkt_buf + (pkt_is_v6 and 24 or 16)
            if is_cf_endpoint(dst_ip_ptr, dst_port, pkt_is_v6, target_is_v6, target_ip_bytes, cfg.target_port, is_wg) then
                local sess = sessions[src_port]
                if sess and sess.is_v6 ~= pkt_is_v6 then sess = nil end
                -- Hot fast-path: already migrated via Official WARP Connected -> Direct (all traffic & rekeys)
                if warp_migrated and sess and sess.migrated then
                    if sess.pending_lead_in then
                        sess.pending_lead_in = false
                        send_direct_lead_in(sess, src_port, addr_in)
                    end
                    local now_s = T.now_ms()
                    T.live.direct_tx_pkts  = T.live.direct_tx_pkts + 1
                    T.live.direct_tx_bytes = T.live.direct_tx_bytes + pay_len
                    T.observe_tx_pkt(pay_len, now_s)
                    T.ring_push(3, src_port, pay_len, C.QUIC_SHORT_1RTT, 1, now_s)
                    -- Direct Lock rule: once migrated, never auto-switch back to Relay (manual [ENTER] only)
                    -- Live 15s Throughput Heartbeat + AI Grace Learning + Idle Session GC
                    if now_s - hb_last_ms >= 15000 and T.live.direct_rx_pkts > 0 then
                        local dt_s = (now_s - hb_last_ms) / 1000.0
                        local tx_kbs = (T.live.direct_tx_bytes - hb_last_tx_b) / 1024.0 / dt_s
                        local rx_kbs = (T.live.direct_rx_bytes - hb_last_rx_b) / 1024.0 / dt_s
                        hb_last_ms = now_s
                        hb_last_tx_b = T.live.direct_tx_bytes
                        hb_last_rx_b = T.live.direct_rx_bytes
                        hb_flush_cnt = hb_flush_cnt + 1
                        if not grace_reported and (T.live.direct_rx_pkts - rx_at_lock) >= 5 then
                            grace_reported = true
                            local next_g = T.report_grace_outcome(target_ep_str, cfg.engine_mode, true)
                            log_msg("%s [AI GRACE] Direct RX healthy -> Next %s grace tuned to %.1fs",
                                ts_prefix(), is_wg and "WireGuard" or "QUIC", next_g / 1000.0)
                            if last_leadin_proto and last_leadin_cnt then
                                local next_l = T.report_leadin_outcome(last_leadin_proto, cfg.engine_mode, last_leadin_cnt, true)
                                log_msg("%s [AI LEAD-IN] %dx healthy -> Next [%d] lead-in count: %dx",
                                    ts_prefix(), last_leadin_cnt, last_leadin_proto, next_l)
                            end
                        end
                        log_msg("%s [LIVE AI] %s | TX: %.1f KB/s | RX: %.1f KB/s | Pkts: %d/%d",
                            ts_prefix(), T.live.active_endpoint, tx_kbs, rx_kbs, T.live.direct_tx_pkts, T.live.direct_rx_pkts)
                        if rx_kbs >= 5.0 then
                            T.bandit_sustain_reward(sess.proto_id, rx_kbs)
                        end
                        for kp, sp in pairs(sessions) do
                            if (not sp.migrated) and (now_s - sp.start_ms) > 180000 then sessions[kp] = nil end
                        end
                        if hb_flush_cnt % 4 == 0 then
                            T.flush_json("ai_report.json")
                        end
                    end
                    wd.WinDivertHelperCalcChecksums(pkt_buf, nbytes, addr_in, 0)
                    wd.WinDivertSend(handle, pkt_buf, nbytes, send_len, addr_in)
                    goto continue_loop
                end

                local qkind, is_init_pkt, is_hs_pkt, is_data_pkt
                if is_wg then
                    qkind = C.inspect_wireguard_packet(pkt_buf, pay_off, pay_len)
                    is_init_pkt = (qkind == C.WG_HANDSHAKE_INIT)
                    is_hs_pkt   = false
                    is_data_pkt = (qkind == C.WG_TRANSPORT_DATA)
                else
                    C.inspect_all_quic_packets(pkt_buf, pay_off, pay_len, quic_kinds, quic_bytes)
                    qkind = quic_kinds[1]
                    is_init_pkt = (qkind == C.QUIC_LONG_INITIAL)
                    is_hs_pkt   = (qkind == C.QUIC_LONG_HANDSHAKE)
                    is_data_pkt = (qkind == C.QUIC_SHORT_1RTT)
                end

                if not sess then
                    local chosen = active_proto_id
                    if chosen == 0 then
                        chosen = T.pick_smart_mask(C.MASQUE_TIER1_PROTO_IDS, last_auto_id)
                        last_auto_id = chosen
                    end
                    local ip_len = pkt_is_v6 and 16 or 4
                    local ep_str = C.format_endpoint(C.format_ip(dst_ip_ptr, pkt_is_v6), dst_port, pkt_is_v6)
                    local if_idx, sub_if_idx = get_addr_ifidx(addr_in)
                    sess = {
                        is_v6 = pkt_is_v6,
                        local_ip = ffi.new(pkt_is_v6 and "uint8_t[16]" or "uint8_t[4]"),
                        target_ip = ffi.new(pkt_is_v6 and "uint8_t[16]" or "uint8_t[4]"),
                        target_port = dst_port,
                        if_idx = if_idx,
                        sub_if_idx = sub_if_idx,
                        ep_str = ep_str,
                        proto_id = chosen,
                        migrated = false,
                        pending_lead_in = false,
                        srv_in_pkts = 0,
                        out_init_unanswered = 0,
                        warmup_done = false,
                        start_ms = T.now_ms(),
                    }
                    ffi.copy(sess.local_ip, src_ip_ptr, ip_len)
                    ffi.copy(sess.target_ip, dst_ip_ptr, ip_len)
                    sessions[src_port] = sess
                    T.stat_attempt(chosen)
                else
                    local ip_len = pkt_is_v6 and 16 or 4
                    ffi.copy(sess.local_ip, src_ip_ptr, ip_len)
                    ffi.copy(sess.target_ip, dst_ip_ptr, ip_len)
                    sess.target_port = dst_port
                    sess.ep_str = C.format_endpoint(C.format_ip(dst_ip_ptr, pkt_is_v6), dst_port, pkt_is_v6)
                end

                local needs_warmup = (is_init_pkt and not sess.warmup_done)

                -- State machine: Official WARP Connected-Driven (Initial via Relay, Rekeys Direct)
                local action = "relay"
                if warp_migrated then
                    sess.migrated = true
                    if sess.pending_lead_in then
                        sess.pending_lead_in = false
                        send_direct_lead_in(sess, src_port, addr_in)
                    end
                    needs_warmup = false
                    action = "direct"
                else
                    if is_init_pkt and sess.srv_in_pkts == 0 then
                        sess.out_init_unanswered = (sess.out_init_unanswered or 0) + 1
                        if cfg.proto_id == 0 and sess.out_init_unanswered >= 3 then
                            sess.out_init_unanswered = 0
                            sess.proto_id = T.pick_smart_mask(C.MASQUE_TIER1_PROTO_IDS, sess.proto_id)
                            log_msg("%s [AI FAST ROTATE] Client :%d -> 3x unanswered Initial -> Mask %s",
                                ts_prefix(), src_port, C.format_protocol_label(sess.proto_id))
                        end
                    end
                    if sess.ep_str ~= primary_ep and T.ep_is_cooled_down(sess.ep_str, dst_port) then
                        T.ring_push(5, src_port, pay_len, qkind, 3)
                        T.stat_drop(sess.proto_id)
                        goto continue_loop
                    end
                    if needs_warmup then
                        sess.warmup_done = true
                        hs_no_reply_cnt = hs_no_reply_cnt + 1
                        if hs_no_reply_cnt >= 4 then
                            hs_no_reply_cnt = 0
                            active_proto_id = T.pick_smart_mask(C.MASQUE_TIER1_PROTO_IDS, sess.proto_id)
                            sess.proto_id = active_proto_id
                            log_msg("%s [AI HANDSHAKE ESCALATE] 4x no-reply -> Switching to Mask %s",
                                ts_prefix(), C.format_protocol_label(active_proto_id))
                        end
                        T.enter_phase(T.PHASE_WARMUP)
                        send_relay_warmup(src_ip_ptr, pkt_is_v6, src_port, sess.proto_id, addr_in)
                        T.enter_phase(T.PHASE_HANDSHAKE)
                    end
                end

                if action == "direct" then
                    wd.WinDivertHelperCalcChecksums(pkt_buf, nbytes, addr_in, 0)
                    wd.WinDivertSend(handle, pkt_buf, nbytes, send_len, addr_in)
                else
                    -- Prepend 16B (IPv4 target) or 28B (IPv6 target) envelope via shared common.lua helpers
                    local env_len     = pkt_is_v6 and C.OUTBOUND_PREPEND_LEN_V6 or C.OUTBOUND_PREPEND_LEN_V4
                    local new_pay_len = pay_len + env_len
                    C.build_outbound_camo(sess.proto_id, out_seq, camo_hdr, 0)
                    out_seq = out_seq + 1

                    if pkt_is_v6 == relay_is_v6 then
                        local new_total = nbytes + env_len
                        ffi.copy(mod_buf, pkt_buf, pay_off)
                        ffi.copy(mod_buf + pay_off + env_len, pkt_buf + pay_off, pay_len)
                        if pkt_is_v6 then
                            C.pack_relay_env_v6(mod_buf, pay_off, camo_hdr, dst_ip_ptr, dst_port, sess.proto_id)
                            C.put_be16(mod_buf, 4, (udp_off - 40) + 8 + new_pay_len)
                            ffi.copy(mod_buf + 24, relay_ip_bytes, 16)
                        else
                            C.pack_relay_env_v4(mod_buf, pay_off, camo_hdr, dst_ip_ptr, dst_port, sess.proto_id)
                            C.put_be16(mod_buf, 2, udp_off + 8 + new_pay_len)
                            ffi.copy(mod_buf + 16, relay_ip_bytes, 4)
                        end
                        C.put_be16(mod_buf, udp_off + 2, cfg.relay_port)
                        C.put_be16(mod_buf, udp_off + 4, 8 + new_pay_len)

                        wd.WinDivertHelperCalcChecksums(mod_buf, new_total, addr_in, 0)
                        send_pkt(mod_buf, new_total, addr_in, "outbound_relay")
                    else
                        if not route_ok then
                            route_ok, local_relay_ip, relay_if_idx = resolve_local_route(relay_ip_bytes, cfg.relay_port, relay_is_v6)
                            if not route_ok then
                                T.stat_drop(sess.proto_id)
                                goto continue_loop
                            end
                        end
                        local out_hdr_len = write_l3_udp_hdr(mod_buf, relay_is_v6, local_relay_ip, relay_ip_bytes, src_port, cfg.relay_port, new_pay_len)
                        if pkt_is_v6 then
                            C.pack_relay_env_v6(mod_buf, out_hdr_len, camo_hdr, dst_ip_ptr, dst_port, sess.proto_id)
                        else
                            C.pack_relay_env_v4(mod_buf, out_hdr_len, camo_hdr, dst_ip_ptr, dst_port, sess.proto_id)
                        end
                        ffi.copy(mod_buf + out_hdr_len + env_len, pkt_buf + pay_off, pay_len)
                        local new_total = out_hdr_len + new_pay_len
                        ffi.copy(addr_tmp, addr_in, ffi.sizeof("WINDIVERT_ADDRESS"))
                        addr_tmp.IPv6 = relay_is_v6 and 1 or 0
                        addr_tmp.IPChecksum = 0; addr_tmp.TCPChecksum = 0; addr_tmp.UDPChecksum = 0
                        if relay_if_idx > 0 then set_addr_ifidx(addr_tmp, relay_if_idx, 0) end
                        wd.WinDivertHelperCalcChecksums(mod_buf, new_total, addr_tmp, 0)
                        send_pkt(mod_buf, new_total, addr_tmp, "outbound_relay_xf")
                    end

                    out_count = out_count + 1
                    T.ring_push(1, src_port, pay_len, qkind, 0)
                    local pspec = C.get_protocol_by_id(sess.proto_id)
                    if is_wg then
                        if is_init_pkt and (out_count <= 2 or out_count % 10 == 0) then
                            local cid = C.extract_wg_clientid(pkt_buf, pay_off, pay_len)
                            log_msg("%s [WG INIT] Client :%d (cid=%s) -> WG Init (%dB) [%d:%s] -> Relay",
                                ts_prefix(), src_port, cid, pay_len, pspec.id, pspec.key)
                            T.record("wg_handshake", src_port, sess.proto_id, "OUT WG Init cid=" .. cid)
                        end
                    else
                        if qkind == C.QUIC_LONG_INITIAL and (out_count <= 2 or out_count % 10 == 0) then
                            log_msg("%s [HANDSHAKE] Client :%d -> Initial (%dB) [%d:%s] -> Relay", ts_prefix(), src_port, pay_len, pspec.id, pspec.key)
                            T.record("handshake_pkt", src_port, sess.proto_id, string.format("OUT Initial %dB", pay_len))
                        elseif qkind == C.QUIC_LONG_HANDSHAKE then
                            log_msg("%s [HANDSHAKE] Client :%d -> Handshake (%dB) [%d:%s] -> Relay", ts_prefix(), src_port, pay_len, pspec.id, pspec.key)
                            T.record("handshake_pkt", src_port, sess.proto_id, string.format("OUT Handshake %dB", pay_len))
                        end
                    end
                end
                goto continue_loop
            end
        else
            -- INBOUND
            local src_ip_ptr = pkt_buf + (pkt_is_v6 and 8 or 12)
            local from_relay = (pkt_is_v6 == relay_is_v6)
                and (src_port == cfg.relay_port)
                and C.bytes_equal(src_ip_ptr, relay_ip_bytes, relay_is_v6 and 16 or 4)

            if from_relay and pay_len >= 8 then
                hs_no_reply_cnt = 0
                in_count = in_count + 1
                local sess = sessions[dst_port]
                -- Silently drop leftover relay packets for losing parallel ports after RELAY LOCKED
                if relay_locked and (not sess or not sess.migrated) then
                    T.stat_drop(sess and sess.proto_id or active_proto_id)
                    goto continue_loop
                end
                if sess then sess.srv_in_pkts = sess.srv_in_pkts + 1 end
                local rest_is_v6   = sess and sess.is_v6 or target_is_v6
                local rest_ip      = sess and sess.target_ip or target_ip_bytes
                local rest_port    = sess and sess.target_port or cfg.target_port
                local locked_proto = sess and sess.proto_id or cfg.proto_id
                if pkt_is_v6 ~= rest_is_v6 and not sess then
                    goto continue_loop
                end

                local new_pay_len = pay_len - 8
                local inspect_off, send_total, send_addr
                if pkt_is_v6 == rest_is_v6 then
                    inspect_off = pay_off
                    send_total  = nbytes - 8
                    ffi.copy(mod_buf, pkt_buf, pay_off)
                    ffi.copy(mod_buf + pay_off, pkt_buf + pay_off + 8, new_pay_len)
                    if rest_is_v6 then
                        C.put_be16(mod_buf, 4, (udp_off - 40) + 8 + new_pay_len)
                        ffi.copy(mod_buf + 8, rest_ip, 16)
                    else
                        C.put_be16(mod_buf, 2, udp_off + 8 + new_pay_len)
                        ffi.copy(mod_buf + 12, rest_ip, 4)
                    end
                    C.put_be16(mod_buf, udp_off, rest_port)
                    C.put_be16(mod_buf, udp_off + 4, 8 + new_pay_len)
                    send_addr = addr_in
                else
                    local in_hdr_len = write_l3_udp_hdr(mod_buf, rest_is_v6, rest_ip, sess.local_ip, rest_port, dst_port, new_pay_len)
                    ffi.copy(mod_buf + in_hdr_len, pkt_buf + pay_off + 8, new_pay_len)
                    inspect_off = in_hdr_len
                    send_total  = in_hdr_len + new_pay_len
                    ffi.copy(addr_tmp, addr_in, ffi.sizeof("WINDIVERT_ADDRESS"))
                    addr_tmp.IPv6 = rest_is_v6 and 1 or 0
                    addr_tmp.IPChecksum = 0; addr_tmp.TCPChecksum = 0; addr_tmp.UDPChecksum = 0
                    set_addr_ifidx(addr_tmp, sess.if_idx, sess.sub_if_idx)
                    send_addr = addr_tmp
                end

                if is_wg then
                    local wg_kind = C.inspect_wireguard_packet(mod_buf, inspect_off, new_pay_len)
                    T.ring_push(2, dst_port, new_pay_len, wg_kind, 0)
                    if wg_kind == C.WG_HANDSHAKE_RESP then
                        local cid = C.extract_wg_clientid(mod_buf, inspect_off, new_pay_len)
                        log_msg("%s [WG HANDSHAKE] Relay -> Stripped [WG Resp (%dB, cid=%s)] -> Client :%d",
                            ts_prefix(), new_pay_len, cid, dst_port)
                        T.record("wg_handshake", dst_port, locked_proto, "IN WG Resp cid=" .. cid)
                    elseif wg_kind == C.WG_COOKIE_REPLY then
                        log_msg("%s [WG COOKIE] Relay -> Stripped [WG Cookie (%dB)] -> Client :%d", ts_prefix(), new_pay_len, dst_port)
                        T.record("wg_cookie", dst_port, locked_proto, "IN WG Cookie")
                    end
                else
                    local qcount = C.inspect_all_quic_packets(mod_buf, inspect_off, new_pay_len, quic_kinds, quic_bytes)
                    T.ring_push(2, dst_port, new_pay_len, quic_kinds[1], 0)
                    for qi = 1, qcount do
                        local k = quic_kinds[qi]
                        local kname = C.QUIC_KIND_NAMES[k] or "QUIC"
                        if k == C.QUIC_LONG_INITIAL or k == C.QUIC_LONG_RETRY or k == C.QUIC_LONG_HANDSHAKE then
                            log_msg("%s [HANDSHAKE] Relay -> Stripped [%s (0x%02x)] -> Client :%d", ts_prefix(), kname, quic_bytes[qi], dst_port)
                            T.record("quic_coalesced", dst_port, locked_proto, string.format("IN %s (0x%02x)", kname, quic_bytes[qi]))
                        end
                    end
                end

                wd.WinDivertHelperCalcChecksums(mod_buf, send_total, send_addr, 0)
                if cfg.zero_csum and not rest_is_v6 then
                    local out_udp_off = inspect_off - 8
                    mod_buf[out_udp_off + 6] = 0; mod_buf[out_udp_off + 7] = 0
                end
                send_pkt(mod_buf, send_total, send_addr, "inbound_relay")
                goto continue_loop
            else
                if is_cf_endpoint(src_ip_ptr, src_port, pkt_is_v6, target_is_v6, target_ip_bytes, cfg.target_port, is_wg) then
                    -- Direct 1-RTT / WG Data inbound from Cloudflare
                    local now_rx = T.now_ms()
                    T.enter_phase(T.PHASE_DIRECT_1RTT)
                    T.live.direct_rx_pkts  = T.live.direct_rx_pkts + 1
                    T.live.direct_rx_bytes = T.live.direct_rx_bytes + pay_len
                    T.observe_rx_pkt(pay_len, now_rx)
                    last_direct_rx_ms = now_rx
                    stall_tx_since_rx = 0
                    if pay_len >= 200 then
                        consecutive_stalls = 0
                    end
                    if T.live.active_endpoint ~= "" then T.ep_mark_rx(T.live.active_endpoint, src_port) end
                    T.ring_push(4, dst_port, pay_len, is_wg and C.WG_TRANSPORT_DATA or C.QUIC_SHORT_1RTT, 1, now_rx)
                    wd.WinDivertSend(handle, pkt_buf, nbytes, send_len, addr_in)
                    goto continue_loop
                end
            end
        end

        wd.WinDivertSend(handle, pkt_buf, nbytes, send_len, addr_in)
        ::continue_loop::
    end

    ffi.C.SetConsoleMode(hStdin, old_mode[0])
    stop_warp_watcher(warp_watcher)
    wd.WinDivertShutdown(handle, 3)
    wd.WinDivertClose(handle)
    T.flush_json("ai_report.json")
    log_msg("[*] Unified AI RCA saved to ai_report.json + wme_session.log. %s engine shut down cleanly.",
        is_wg and "WireGuard" or "MASQUE")
    T.close_session_log()
end

-- =========================================================================
-- CLI ENTRYPOINT & OFFICIAL CLOUDFLARE WARP AUTO-CONFIG
-- =========================================================================
local function prompt(msg)
    io.write(msg); io.flush()
    return (io.read("*l") or ""):match("^%s*(.-)%s*$")
end

local function print_all_protocols()
    print("\n  Camouflage Protocols (17 L4 Masks + AI Auto):")
    print("    [ 0] auto     - AI Smart Auto-Rotation (Discounted UCB1 Tier-1 Masks)")
    for id = 1, 17 do
        local p = C.PROTOCOLS[id]
        local tag = (id == 7 or id == 10 or id == 4 or id == 5) and " *Tier-1*" or ""
        print(string.format("    [%2d] %-8s - %s%s", p.id, p.key, p.name, tag))
    end
end

local function find_warp_cli()
    local std_path = [[C:\Program Files\Cloudflare\Cloudflare WARP\warp-cli.exe]]
    local f = io.open(std_path, "rb")
    if f then f:close(); return std_path end
    local p = io.popen("where warp-cli 2>nul")
    if p then
        local out = (p:read("*l") or ""):match("^%s*(.-)%s*$")
        p:close()
        if out ~= "" then return out end
    end
    return nil
end

local function exec_warp_cli(warp_bin, args)
    local cmd = string.format('""%s" %s 2>&1"', warp_bin, args)
    local p = io.popen(cmd)
    if not p then return false, "popen_failed" end
    local out = (p:read("*a") or ""):match("^%s*(.-)%s*$")
    local ok = p:close()
    return ok == true or ok == 0, out
end

local function ensure_relay_excluded(warp_bin, relay_ip)
    if not warp_bin or not relay_ip or relay_ip == "" then return end
    local bare_ip = relay_ip:gsub("^%[", ""):gsub("%]$", ""):match("^([^/]+)")
    if not bare_ip or bare_ip == "" then return end
    local relay_is_v6 = C.is_ipv6_str(bare_ip)
    local expected = bare_ip .. (relay_is_v6 and "/128" or "/32")
    local _, ip_list = exec_warp_cli(warp_bin, "tunnel ip list")
    local already = false
    if ip_list then
        for line in ip_list:gmatch("[^\r\n]+") do
            local route = line:match("^%s*([^%s]+)")
            if route == expected then
                already = true
                break
            end
        end
    end
    if already then
        print(string.format("  [OK] Relay IP %s already in WARP Split Tunnel Exclude list", expected))
        T.record("warp_cli_exclude", 0, 0, expected .. " already excluded")
    else
        local ok_add, out_add = exec_warp_cli(warp_bin, "tunnel ip add " .. bare_ip)
        print(string.format("  [%s] Exclude Relay IP %s (warp-cli tunnel ip add %s)%s",
            ok_add and "OK" or "WARN", expected, bare_ip, (not ok_add and out_add ~= "") and (" (" .. out_add .. ")") or ""))
        T.record("warp_cli_exclude", 0, 0, bare_ip .. " add -> " .. (ok_add and "OK" or out_add))
    end
end

local function configure_official_warp(relay_ip, target_ip, target_port, warp_mode, engine_mode, tunnel_mtu)
    local warp_bin = find_warp_cli()
    if not warp_bin then
        print("[WARN] warp-cli.exe not found in C:\\Program Files\\Cloudflare\\Cloudflare WARP\\ or PATH.")
        return false, nil
    end

    local is_wg        = (engine_mode == "wireguard")
    local target_is_v6 = C.is_ipv6_str(target_ip)
    local target_ep    = C.format_endpoint(target_ip, target_port, target_is_v6)
    local eff_mtu      = math.max(1280, math.min(1380, tonumber(tunnel_mtu) or 1280))

    print(string.format("\n[*] Configuring Official Cloudflare WARP (%s)...", warp_bin))
    local steps = {
        { args = "disconnect",                                           label = "Disconnect active session" },
        { args = "mode " .. warp_mode,                                   label = "Set WARP mode -> " .. warp_mode },
    }
    if is_wg then
        steps[#steps + 1] = { args = "tunnel protocol set WireGuard",    label = "Set tunnel protocol -> WireGuard" }
    else
        steps[#steps + 1] = { args = "tunnel protocol set MASQUE",       label = "Set tunnel protocol -> MASQUE" }
        steps[#steps + 1] = { args = "tunnel masque-options set h3-only",label = "Set MASQUE HTTP/3 -> h3-only" }
    end
    steps[#steps + 1] = { args = "tunnel endpoint set " .. target_ep,    label = "Set endpoint -> " .. target_ep }
    steps[#steps + 1] = { args = "tunnel mtu set " .. eff_mtu,           label = string.format("Set Tunnel MTU -> %d (PMTUD disabled)", eff_mtu) }

    for _, st in ipairs(steps) do
        local ok, out = exec_warp_cli(warp_bin, st.args)
        local status = ok and "OK" or "WARN"
        print(string.format("  [%s] %s%s", status, st.label, (not ok and out ~= "") and (" (" .. out .. ")") or ""))
        T.record("warp_cli_step", 0, 0, st.label .. " -> " .. status)
    end

    ensure_relay_excluded(warp_bin, relay_ip)
    return true, warp_bin
end

local function main()
    print("=========================================================================")
    print("  Warp Migration Engine - MASQUE & WireGuard Edition (LuaJIT 2.1 + FFI)")
    print("=========================================================================")

    local saved = load_config()
    local is_saved = (saved.relay_ip ~= nil and saved.warp_configured == true)
    local saved_engine = saved.engine_mode or "masque"

    if is_saved then
        local r_ep = C.format_endpoint(saved.relay_ip, saved.relay_port or 2632, C.is_ipv6_str(saved.relay_ip))
        local def_t = (saved_engine == "wireguard") and C.WG_DEFAULT_IP or C.WARP_DEFAULT_IP
        local def_p = (saved_engine == "wireguard") and C.WG_DEFAULT_PORT or C.WARP_DEFAULT_PORT
        local t_ip = saved.target_ip or def_t
        local t_ep = C.format_endpoint(t_ip, saved.target_port or def_p, C.is_ipv6_str(t_ip))
        print(string.format("  Saved Profile  : Engine=%s | Relay %s | Target %s | MTU=%d | WARP: %s",
            saved_engine:upper(), r_ep, t_ep, saved.tunnel_mtu or 1280, saved.warp_mode or "warp"))
    end

    print_all_protocols()
    local def_p = saved.proto_id or 7
    local p_prompt = is_saved
        and string.format("\nSelect Protocol [0..17, f=Fast-Start saved, Enter for %d (%s)]: ", def_p, def_p == 0 and "auto" or C.get_protocol_by_id(def_p).key)
        or  string.format("\nSelect Protocol [0..17, Enter for %d (%s)]: ", def_p, def_p == 0 and "auto" or C.get_protocol_by_id(def_p).key)
    local raw_p = prompt(p_prompt)

    local fast_start = (is_saved and raw_p:lower() == "f")
    local proto_id = tonumber(raw_p)
    if not proto_id or proto_id < 0 or proto_id > 17 then proto_id = def_p end

    if fast_start then
        local t_ip   = saved.target_ip or ((saved_engine == "wireguard") and C.WG_DEFAULT_IP or C.WARP_DEFAULT_IP)
        local t_port = saved.target_port or ((saved_engine == "wireguard") and C.WG_DEFAULT_PORT or C.WARP_DEFAULT_PORT)
        local warp_ok, warp_bin = configure_official_warp(saved.relay_ip, t_ip, t_port, saved.warp_mode or "warp", saved_engine, saved.tunnel_mtu or 1280)
        if not warp_ok then return end
        run_engine({
            engine_mode       = saved_engine,
            proto_id          = proto_id,
            target_ip         = t_ip,
            target_port       = t_port,
            relay_ip          = saved.relay_ip,
            relay_port        = saved.relay_port or 2632,
            warp_auto_setup   = true,
            warp_mode         = saved.warp_mode or "warp",
            warp_cli_bin      = warp_bin,
            warp_auto_connect = saved.warp_auto_connect,
            zero_csum         = false,
        })
        return
    end

    print("\n  Select Tunnel Engine:")
    print("    [1] QUIC / MASQUE (HTTP/3 — Connected-Driven + AI Grace 1-5s)")
    print("    [2] WireGuard     (Noise_IKpsk2 — Connected-Driven + AI Grace 1-5s)")
    local def_eng_num = (saved_engine == "wireguard") and "2" or "1"
    local eng_ans = prompt(string.format("Select Engine [1 or 2, Enter for %s]: ", def_eng_num))
    local engine_mode = (eng_ans == "2" or (eng_ans == "" and def_eng_num == "2")) and "wireguard" or "masque"

    local pspec_sel = C.get_protocol_by_id(proto_id == 0 and 7 or proto_id)
    local suggested_port = pspec_sel.default_port or 2632
    local relay_ip, relay_port = saved.relay_ip, saved.relay_port or suggested_port
    local ans
    if relay_ip then
        local r_disp = C.format_endpoint(relay_ip, relay_port, C.is_ipv6_str(relay_ip))
        ans = prompt(string.format("\nUse saved Relay Server [%s]? (Enter to keep, or IP:PORT / [IPv6]:PORT; suggested %s port: %d): ",
            r_disp, pspec_sel.key, suggested_port))
    else
        ans = prompt(string.format("\nEnter Relay Server [IP:PORT or [IPv6]:PORT, e.g. 198.51.100.1:%d]: ", suggested_port))
    end
    if ans ~= "" then
        local ip, p = C.parse_endpoint_str(ans, relay_port)
        if ip then relay_ip = ip; relay_port = p else print("[!] Invalid Relay IP:PORT."); return end
    end
    if not relay_ip or relay_ip == "" then print("[!] Relay IP required."); return end

    local def_t_ip   = (engine_mode == "wireguard") and (saved.wg_target_ip or C.WG_DEFAULT_IP) or (saved.masque_target_ip or C.WARP_DEFAULT_IP)
    local def_t_port = (engine_mode == "wireguard") and (saved.wg_target_port or C.WG_DEFAULT_PORT) or (saved.masque_target_port or C.WARP_DEFAULT_PORT)
    if saved.target_ip and saved_engine == engine_mode then
        def_t_ip   = saved.target_ip
        def_t_port = saved.target_port or def_t_port
    end
    local t_disp = C.format_endpoint(def_t_ip, def_t_port, C.is_ipv6_str(def_t_ip))
    local t_ans = prompt(string.format("WARP Target Endpoint [%s]? (Enter to keep, or IP:PORT / [IPv6]:PORT): ", t_disp))
    local target_ip, target_port = def_t_ip, def_t_port
    if t_ans ~= "" then
        local tip, tp = C.parse_endpoint_str(t_ans, def_t_port)
        if tip then target_ip = tip; target_port = tp else print("[!] Invalid Target IP:PORT, keeping default.") end
    end

    local masque_t_ip   = (engine_mode == "masque")    and target_ip   or (saved.masque_target_ip   or C.WARP_DEFAULT_IP)
    local masque_t_port = (engine_mode == "masque")    and target_port or (saved.masque_target_port or C.WARP_DEFAULT_PORT)
    local wg_t_ip       = (engine_mode == "wireguard") and target_ip   or (saved.wg_target_ip       or C.WG_DEFAULT_IP)
    local wg_t_port     = (engine_mode == "wireguard") and target_port or (saved.wg_target_port     or C.WG_DEFAULT_PORT)

    local def_mtu = saved.tunnel_mtu or 1280
    local mtu_ans = prompt(string.format("Tunnel MTU [1280..1380, Enter for %d (disables PMTUD)]: ", def_mtu))
    local tunnel_mtu = tonumber(mtu_ans) or def_mtu
    if tunnel_mtu < 1280 then tunnel_mtu = 1280 elseif tunnel_mtu > 1380 then tunnel_mtu = 1380 end

    local warp_bin = find_warp_cli()
    if not warp_bin then
        print("[!] Official Cloudflare WARP CLI (warp-cli.exe) not found. Install Cloudflare WARP first.")
        return
    end
    print("  [1] Full Tunnel (warp) [Recommended — routes all Windows traffic]")
    print("  [2] Local SOCKS5 Proxy (proxy on 127.0.0.1:40000)")
    local def_wm = (saved.warp_mode == "proxy") and "2" or "1"
    local wm = prompt(string.format("\nSelect Official WARP Mode [1 or 2, Enter for %s]: ", def_wm))
    local warp_mode = (wm == "2" or (wm == "" and def_wm == "2")) and "proxy" or "warp"
    local warp_auto = configure_official_warp(relay_ip, target_ip, target_port, warp_mode, engine_mode, tunnel_mtu)
    local warp_auto_connect = false
    if warp_auto then
        local ac = prompt("Auto-connect Cloudflare WARP right after engine starts? [Y/n]: "):lower()
        warp_auto_connect = (ac == "" or ac == "y" or ac == "yes")
    end

    save_config({
        engine_mode        = engine_mode,
        relay_ip           = relay_ip,
        relay_port         = relay_port,
        target_ip          = target_ip,
        target_port        = target_port,
        masque_target_ip   = masque_t_ip,
        masque_target_port = masque_t_port,
        wg_target_ip       = wg_t_ip,
        wg_target_port     = wg_t_port,
        proto_id           = proto_id,
        tunnel_mtu         = tunnel_mtu,
        warp_mode          = warp_mode,
        warp_configured    = warp_auto,
        warp_auto_connect  = warp_auto_connect,
    })

    run_engine({
        engine_mode       = engine_mode,
        proto_id          = proto_id,
        target_ip         = target_ip,
        target_port       = target_port,
        relay_ip          = relay_ip,
        relay_port        = relay_port,
        warp_auto_setup   = warp_auto,
        warp_mode         = warp_mode,
        warp_cli_bin      = warp_bin,
        warp_auto_connect = warp_auto_connect,
        zero_csum         = false,
    })
end

main()
