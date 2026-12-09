#!/usr/bin/env lua
-- pingmon.lua - Stateful Cascade IPv4 Monitor (Adaptive Screen Layout)
-- Usage: lua pingmon.lua [-c threshold] [-w window_sec] [-m rtt|avg|compact] [-a auto|full|oct1|oct2] [-p ports] [-A] [-W] <IP|CIDR> [...]

--------------------------------------------------------------------------------
-- 1. 定数・設定
--------------------------------------------------------------------------------
local CONFIG = {
  fail_threshold      = 5,                      -- この回数を超えたら DOWN (デフォルト: 6回目でDOWN)
  warn_window_sec     = 600,                    -- WARNING回数を集計する直近時間窓 (秒)
  warn_display_max    = 99,                     -- ホストごとのWARNING表示上限
  timeout_sec         = 1,                      -- ICMP / nc タイムアウト (秒)
  probe_timeout       = 0.5,                    -- LuaSocket 時のプローブタイムアウト (秒)
  interval_sec        = 1,                      -- 通常送出間隔 (秒)
  down_check_interval = 60,                     -- DOWN確定後の再検査間隔 (秒)
  rtt_history         = 100,                    -- 保持する過去RTTの件数
  batch_size          = 256,                    -- シェル並列実行時の同時プロセス上限
  display_mode        = "rtt",                  -- 表示モード: "rtt", "avg", "compact"
  addr_mode           = "auto",                 -- アドレス表示モード: "auto", "full", "oct1", "oct2"
  tcp_ports           = { 22, 80, 443, 3389 },  -- Step 2 で確認するTCPポート群
  smb_ports           = { 445, 139 },           -- Step 3 で確認するSMBポート群
  use_arp             = true,                   -- Step 2 で ARP Cache 検出を行う
  use_win_probe       = true,                   -- Step 3 で NetBIOS/SMB 検出を行う
}

local ANSI = {
  RESET     = "\27[0m",
  BOLD      = "\27[1m",
  RED       = "\27[31m",
  GREEN     = "\27[32m",
  YELLOW    = "\27[33m",
  BLUE      = "\27[94m",
  MAGENTA   = "\27[35m",    -- scan (Purple) 用
  CYAN      = "\27[36m",    -- Windows (水色) 用
  B_RED     = "\27[1;31m",
  B_GREEN   = "\27[1;32m",
  B_YELLOW  = "\27[1;33m",
  B_BLUE    = "\27[1;94m",
  B_MAGENTA = "\27[1;35m",
  B_CYAN    = "\27[1;36m",
  HOME      = "\27[H",
  CLR_ED    = "\27[J",
  CLR_EL    = "\27[K",
}

-- ネットワークブロック見出し用のローテーションカラー
local BLOCK_COLORS = {
  "\27[1;36m", -- Bright Cyan
  "\27[1;35m", -- Bright Magenta
  "\27[1;37m", -- Bright White
  "\27[1;96m", -- Light Cyan
  "\27[1;95m", -- Light Magenta
}

local SPINNER = { "|", "/", "-", "\\" }

-- ポート番号からOSを推測するマップ
local PORT_OS_HINT = {
  [22]   = "unix",
  [135]  = "win",
  [139]  = "win",
  [445]  = "win",
  [3389] = "win",
  [5985] = "win",
  [5986] = "win",
}

-- NetBIOS Node Status Request (NBSTAT) UDPパケット (50 bytes)
local NBSTAT_QUERY =
  "\128\240\000\016\000\001\000\000\000\000\000\000" ..
  "\032CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\000\000\033\000\001"

-- LuaSocket が利用可能ならロード（TCP/NetBIOS監視をLua単体で完結させるため）
local HAS_LUASOCKET, socket = pcall(require, "socket")

--------------------------------------------------------------------------------
-- 2. 環境検出 (OS / 各種外部コマンド / ターミナルサイズ)
--------------------------------------------------------------------------------
local function exec_capture(cmd)
  local h = io.popen(cmd)
  if not h then return "" end
  local out = h:read("*a") or ""
  h:close()
  return out
end

local function has_cmd(name)
  return exec_capture("command -v " .. name .. " </dev/null 2>/dev/null"):gsub("%s+", "") ~= ""
end

local function detect_env()
  return {
    os            = exec_capture("uname -s </dev/null 2>/dev/null"):gsub("%s+", ""),
    has_fping     = has_cmd("fping"),
    has_arping    = has_cmd("arping"),
    has_nc        = has_cmd("nc"),
    has_nmblookup = has_cmd("nmblookup"),
    has_socket    = HAS_LUASOCKET,
  }
end

local function get_terminal_size()
  local out = exec_capture("stty size </dev/tty 2>/dev/null")
  local rows, cols = out:match("(%d+)%s+(%d+)")
  return tonumber(rows) or 24, tonumber(cols) or 80
end

--------------------------------------------------------------------------------
-- 3. IPv4 / CIDR 展開 & グループ構築 (Lua 5.1-5.4 互換の算術演算)
--------------------------------------------------------------------------------
local function ip_to_int(ip)
  local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
  if not (a and b and c and d) then return nil end
  if a > 255 or b > 255 or c > 255 or d > 255 then return nil end
  return ((a * 256 + b) * 256 + c) * 256 + d
end

local function int_to_ip(n)
  local d = n % 256; n = math.floor(n / 256)
  local c = n % 256; n = math.floor(n / 256)
  local b = n % 256; n = math.floor(n / 256)
  local a = n % 256
  return string.format("%d.%d.%d.%d", a, b, c, d)
end

local function add_to_group(g_ctx, net_addr, prefix, ip_int)
  local key = tostring(net_addr) .. "/" .. tostring(prefix)
  local grp = g_ctx.map[key]
  if not grp then
    grp = {
      net_addr = net_addr,
      prefix   = prefix,
      label    = string.format("%s/%d", int_to_ip(net_addr), prefix),
      ip_set   = {},
      hosts    = {},
    }
    g_ctx.map[key] = grp
    g_ctx.list[#g_ctx.list + 1] = grp
  end
  grp.ip_set[ip_int] = true
end

local function expand_target(spec, ip_set, g24_ctx, g16_ctx)
  local ip_str, prefix_str = spec:match("^([^/]+)/(%d+)$")
  if not ip_str then
    local n = ip_to_int(spec)
    if not n then return false, "Invalid IP: " .. tostring(spec) end
    ip_set[n] = true
    local net24_addr = math.floor(n / 256) * 256
    local net16_addr = math.floor(n / 65536) * 65536
    add_to_group(g24_ctx, net24_addr, 24, n)
    add_to_group(g16_ctx, net16_addr, 16, n)
    return true
  end

  local base = ip_to_int(ip_str)
  local prefix = tonumber(prefix_str)
  if not base or not prefix or prefix < 0 or prefix > 32 then
    return false, "Invalid CIDR: " .. tostring(spec)
  end

  local host_bits = 32 - prefix
  local block_size = 2 ^ host_bits
  local net_addr = math.floor(base / block_size) * block_size
  local bcast_addr = net_addr + block_size - 1

  local start_ip, end_ip
  if prefix >= 31 then
    start_ip, end_ip = net_addr, bcast_addr
  else
    start_ip, end_ip = net_addr + 1, bcast_addr - 1
  end

  for n = start_ip, end_ip do
    ip_set[n] = true

    -- (A) oct1 用 (/24 〜 /32 単位、/23 以下は /24 に分割)
    if prefix >= 24 then
      add_to_group(g24_ctx, net_addr, prefix, n)
    else
      local net24_addr = math.floor(n / 256) * 256
      add_to_group(g24_ctx, net24_addr, 24, n)
    end

    -- (B) oct2 用 (/16 〜 /24 単位、/15 以下は /16 に分割)
    if prefix >= 16 and prefix <= 23 then
      add_to_group(g16_ctx, net_addr, prefix, n)
    else
      local net16_addr = math.floor(n / 65536) * 65536
      add_to_group(g16_ctx, net16_addr, 16, n)
    end
  end
  return true
end

--------------------------------------------------------------------------------
-- 4. ホスト状態管理 & RTT統計 & OS推測 & 直近WARNING履歴
--------------------------------------------------------------------------------
local function create_host(ip_int)
  return {
    ip_int           = ip_int,
    ip               = int_to_ip(ip_int),
    oct3             = math.floor(ip_int / 256) % 256, -- 第3オクテット (0〜255)
    oct4             = ip_int % 256,                   -- 第4オクテット (0〜255)
    state            = "INIT",                         -- INIT, OK, WARN, DOWN
    method           = nil,                            -- 直近で成功したメソッド
    port             = nil,                            -- 直近で応答したTCPポート番号
    preferred_method = nil,                            -- 確定した監視メソッド
    preferred_port   = nil,                            -- 確定したTCP/SMBポート番号
    ever_seen        = false,                          -- 一度でも応答があったか
    os_type          = nil,                            -- "win", "unix", "net", nil
    os_checked       = false,                          -- OS判定済みフラグ
    fail_count       = 0,
    warn_ts          = {},                             -- 直近 warn_window_sec 秒以内のWARNING時刻キュー
    warn_head        = 1,
    warn_tail        = 0,
    warn_recent      = 0,                              -- 直近 warn_window_sec 秒以内のWARNING回数 (最大99)
    last_down_check  = nil,                            -- DOWN確定後の最終検査時刻
    last_rtt         = nil,
    rtts             = {},
    rtt_idx          = 0,
    rtt_count        = 0,
  }
end

local function finalize_groups(g_ctx, ip_to_host)
  local list = g_ctx.list
  table.sort(list, function(a, b)
    if a.net_addr ~= b.net_addr then
      return a.net_addr < b.net_addr
    end
    return a.prefix < b.prefix
  end)

  for i = 1, #list do
    local grp = list[i]
    local ints = {}
    for ip_int in pairs(grp.ip_set) do
      ints[#ints + 1] = ip_int
    end
    table.sort(ints)
    for j = 1, #ints do
      grp.hosts[j] = ip_to_host[ints[j]]
    end
    grp.ip_set = nil
  end
  return list
end

local function push_warn_ts(host, now)
  host.warn_tail = host.warn_tail + 1
  host.warn_ts[host.warn_tail] = now
end

local function prune_warn_ts(host, now)
  local cutoff = now - CONFIG.warn_window_sec
  while host.warn_head <= host.warn_tail and host.warn_ts[host.warn_head] <= cutoff do
    host.warn_ts[host.warn_head] = nil
    host.warn_head = host.warn_head + 1
  end
  if host.warn_head > host.warn_tail then
    host.warn_head = 1
    host.warn_tail = 0
  end
  local raw = host.warn_tail - host.warn_head + 1
  host.warn_recent = math.min(CONFIG.warn_display_max, raw)
  return host.warn_recent
end

local function guess_os_from_ttl(ttl)
  if not ttl then return nil end
  if ttl > 64 and ttl <= 128 then
    return "win"
  elseif ttl <= 64 then
    return "unix"
  else
    return "net"
  end
end

local function record_rtt(host, rtt)
  host.last_rtt = rtt
  if rtt and rtt >= 0 then
    host.rtt_idx = (host.rtt_idx % CONFIG.rtt_history) + 1
    host.rtts[host.rtt_idx] = rtt
    if host.rtt_count < CONFIG.rtt_history then
      host.rtt_count = host.rtt_count + 1
    end
  end
end

-- 統計算出メソッド (min, max, avg, stddev)
local function calc_stats(host)
  local n = host.rtt_count
  if n == 0 then return nil end
  local min_v, max_v, sum = math.huge, -math.huge, 0
  for i = 1, n do
    local v = host.rtts[i]
    if v < min_v then min_v = v end
    if v > max_v then max_v = v end
    sum = sum + v
  end
  local avg = sum / n
  local sq_sum = 0
  for i = 1, n do
    local diff = host.rtts[i] - avg
    sq_sum = sq_sum + diff * diff
  end
  local stddev = math.sqrt(sq_sum / n)
  return { min = min_v, max = max_v, avg = avg, stddev = stddev, count = n }
end

-- 将来拡張用: 状態変化TSVログ出力フック
local function on_state_change(host, old_state, new_state)
  local _ = host; _ = old_state; _ = new_state
end

--------------------------------------------------------------------------------
-- 5. 監視バックエンド (Step 1: ICMP / Step 2: ARP & TCP / Step 3: NetBIOS & SMB)
--------------------------------------------------------------------------------
local function get_ping_timeout_opt(os_name)
  if os_name == "Linux" then
    return string.format("-W %d", CONFIG.timeout_sec)
  else
    return string.format("-W %d", CONFIG.timeout_sec * 1000)
  end
end

-- [Step 1-A] ICMP: fping
local function run_fping(target_hosts, results)
  local total = #target_hosts
  local chunk_size = 500
  for start_i = 1, total, chunk_size do
    local end_i = math.min(start_i + chunk_size - 1, total)
    local ip_list = {}
    for i = start_i, end_i do
      ip_list[#ip_list + 1] = target_hosts[i].ip
    end
    local cmd = string.format(
      "fping -e -r 0 -t %d %s </dev/null 2>&1",
      CONFIG.timeout_sec * 1000,
      table.concat(ip_list, " ")
    )
    local h = io.popen(cmd)
    if h then
      for line in h:lines() do
        local ip, rtt = line:match("^([%d%.]+)%s+is%s+alive%s+%(([%d%.]+)%s*ms%)")
        if ip and rtt then
          results[ip] = { rtt = tonumber(rtt), method = "ICMP" }
        end
      end
      h:close()
    end
  end
end

-- [Step 1-A'] fping利用時の初回TTLプローブ（疎通確認済み・OS未判定ホストのみ1回実行）
local function probe_ttl_once(target_ips, os_name, results)
  local timeout_opt = get_ping_timeout_opt(os_name)
  local total = #target_ips
  for start_i = 1, total, CONFIG.batch_size do
    local end_i = math.min(start_i + CONFIG.batch_size - 1, total)
    local cmds = {}
    for i = start_i, end_i do
      local ip = target_ips[i]
      cmds[#cmds + 1] = string.format(
        "(out=$(ping -c 1 %s %s </dev/null 2>/dev/null) && printf 'TTL %s %%s\\n' \"$(printf '%%s' \"$out\" | tr '\\n' ' ')\") &",
        timeout_opt, ip, ip
      )
    end
    cmds[#cmds + 1] = "wait"

    local h = io.popen(table.concat(cmds, "\n"))
    if h then
      for line in h:lines() do
        local ip = line:match("^TTL%s+([%d%.]+)%s+")
        local ttl = tonumber(line:match("[Tt][Tt][Ll]=(%d+)"))
        if ip and ttl and results[ip] then
          results[ip].ttl = ttl
        end
      end
      h:close()
    end
  end
end

-- [Step 1-B] ICMP: OS標準 ping (RTT と TTL を同時取得)
local function run_std_ping(target_hosts, os_name, results)
  local timeout_opt = get_ping_timeout_opt(os_name)
  local total = #target_hosts
  for start_i = 1, total, CONFIG.batch_size do
    local end_i = math.min(start_i + CONFIG.batch_size - 1, total)
    local cmds = {}
    for i = start_i, end_i do
      local ip = target_hosts[i].ip
      cmds[#cmds + 1] = string.format(
        "(out=$(ping -c 1 %s %s </dev/null 2>/dev/null) && printf 'OK %s %%s\\n' \"$(printf '%%s' \"$out\" | tr '\\n' ' ')\") &",
        timeout_opt, ip, ip
      )
    end
    cmds[#cmds + 1] = "wait"

    local h = io.popen(table.concat(cmds, "\n"))
    if h then
      for line in h:lines() do
        local ip = line:match("^OK%s+([%d%.]+)%s+")
        local rtt = line:match("time[=<]([%d%.]+)")
        local ttl = tonumber(line:match("[Tt][Tt][Ll]=(%d+)"))
        if ip then
          results[ip] = {
            rtt = tonumber(rtt) or 0.0,
            ttl = ttl,
            method = "ICMP",
          }
        end
      end
      h:close()
    end
  end
end

-- [Step 2-A] ARP Cache 検出 (arping 存在時)
local function run_arp_cache_check(target_ips, env, results)
  local arp_opt = (env.os == "Linux") and "-c 1 -w 1" or "-c 1 -t 1"
  local total = #target_ips
  for start_i = 1, total, CONFIG.batch_size do
    local end_i = math.min(start_i + CONFIG.batch_size - 1, total)
    local cmds = {}
    for i = start_i, end_i do
      local ip = target_ips[i]
      cmds[#cmds + 1] = string.format(
        "arping %s %s </dev/null >/dev/null 2>&1 &",
        arp_opt, ip
      )
    end
    cmds[#cmds + 1] = "wait"
    os.execute(table.concat(cmds, "\n"))
  end

  local arp_alive = {}
  local h = io.popen("arp -an </dev/null 2>/dev/null")
  if h then
    for line in h:lines() do
      local ip = line:match("%(([%d%.]+)%)")
      if ip and not line:match("incomplete") and line:match("%x+:%x+:%x+") then
        arp_alive[ip] = true
      end
    end
    h:close()
  end

  for i = 1, #target_ips do
    local ip = target_ips[i]
    if arp_alive[ip] and not results[ip] then
      results[ip] = { rtt = nil, method = "ARP" }
    end
  end
end

-- [Step 2-B / Step 3-B] (ip, port) タスク並列監視: LuaSocket (純Lua)
local function run_tcp_tasks_luasocket(tasks, method_name, os_override, results)
  local pending = {}
  local sock_list = {}
  local t_start = socket.gettime()

  for i = 1, #tasks do
    local ip, port = tasks[i].ip, tasks[i].port
    if not results[ip] then
      local s = socket.tcp()
      if s then
        s:settimeout(0)
        local ok, err = s:connect(ip, port)
        local now = socket.gettime()
        if ok then
          results[ip] = {
            rtt = (now - t_start) * 1000,
            method = method_name,
            port = port,
            os_hint = os_override or PORT_OS_HINT[port],
          }
          s:close()
        elseif err == "timeout" or err == "Operation already in progress" then
          pending[s] = { ip = ip, port = port, t0 = now }
          sock_list[#sock_list + 1] = s
        else
          s:close()
        end
      end
    end
  end

  local deadline = t_start + CONFIG.probe_timeout
  while #sock_list > 0 do
    local remain = deadline - socket.gettime()
    if remain <= 0 then break end
    local _, writable = socket.select(nil, sock_list, remain)
    local now = socket.gettime()
    if not writable or #writable == 0 then break end

    local done = {}
    for _, s in ipairs(writable) do
      local info = pending[s]
      if info then
        if s:getpeername() and not results[info.ip] then
          results[info.ip] = {
            rtt = (now - info.t0) * 1000,
            method = method_name,
            port = info.port,
            os_hint = os_override or PORT_OS_HINT[info.port],
          }
        end
        s:close()
        pending[s] = nil
        done[s] = true
      end
    end

    local next_list = {}
    for _, s in ipairs(sock_list) do
      if not done[s] then next_list[#next_list + 1] = s end
    end
    sock_list = next_list
  end

  for _, s in ipairs(sock_list) do
    s:close()
  end
end

-- [Step 2-B / Step 3-B] (ip, port) タスク並列監視: nc フォールバック
local function run_tcp_tasks_nc(tasks, method_name, os_override, results, os_name)
  local nc_opts = (os_name == "Darwin")
    and string.format("-z -G %d -w %d", CONFIG.timeout_sec, CONFIG.timeout_sec)
    or  string.format("-z -w %d", CONFIG.timeout_sec)

  local total = #tasks
  for start_i = 1, total, CONFIG.batch_size do
    local end_i = math.min(start_i + CONFIG.batch_size - 1, total)
    local cmds = {}
    for i = start_i, end_i do
      local t = tasks[i]
      cmds[#cmds + 1] = string.format(
        "(nc %s %s %d </dev/null >/dev/null 2>&1 && echo 'OK %s %d') &",
        nc_opts, t.ip, t.port, t.ip, t.port
      )
    end
    cmds[#cmds + 1] = "wait"

    local h = io.popen(table.concat(cmds, "\n"))
    if h then
      for line in h:lines() do
        local ip, port_s = line:match("^OK%s+([%d%.]+)%s+(%d+)")
        local port = tonumber(port_s)
        if ip and port and not results[ip] then
          results[ip] = {
            rtt = nil,
            method = method_name,
            port = port,
            os_hint = os_override or PORT_OS_HINT[port],
          }
        end
      end
      h:close()
    end
  end
end

-- [Step 3-A] NetBIOS 試験 (UDP 137: LuaSocket NBSTAT / nmblookup フォールバック)
local function run_netbios_check(target_ips, env, results)
  if env.has_socket then
    local udp = socket.udp()
    if not udp then return end
    udp:settimeout(0)
    local sent_time = {}
    local t_start = socket.gettime()

    for i = 1, #target_ips do
      local ip = target_ips[i]
      udp:sendto(NBSTAT_QUERY, ip, 137)
      sent_time[ip] = socket.gettime()
    end

    local deadline = t_start + CONFIG.probe_timeout
    local pending_count = #target_ips
    while pending_count > 0 do
      local remain = deadline - socket.gettime()
      if remain <= 0 then break end
      local readable = socket.select({ udp }, nil, remain)
      if not readable or #readable == 0 then break end
      while true do
        local data, ip = udp:receivefrom()
        local now = socket.gettime()
        if not data then break end
        if ip and sent_time[ip] and not results[ip] then
          results[ip] = {
            rtt = (now - sent_time[ip]) * 1000,
            method = "NBNS",
            os_hint = "win",
          }
          sent_time[ip] = nil
          pending_count = pending_count - 1
        end
      end
    end
    udp:close()
  elseif env.has_nmblookup then
    local timeout_prefix = ""
    if has_cmd("timeout") then
      timeout_prefix = "timeout 1 "
    elseif has_cmd("gtimeout") then
      timeout_prefix = "gtimeout 1 "
    else
      return
    end

    local total = #target_ips
    for start_i = 1, total, CONFIG.batch_size do
      local end_i = math.min(start_i + CONFIG.batch_size - 1, total)
      local cmds = {}
      for i = start_i, end_i do
        local ip = target_ips[i]
        cmds[#cmds + 1] = string.format(
          "(%snmblookup -A %s </dev/null 2>/dev/null | grep -q '<00>' && echo 'OK %s') &",
          timeout_prefix, ip, ip
        )
      end
      cmds[#cmds + 1] = "wait"

      local h = io.popen(table.concat(cmds, "\n"))
      if h then
        for line in h:lines() do
          local ip = line:match("^OK%s+([%d%.]+)")
          if ip and not results[ip] then
            results[ip] = { rtt = nil, method = "NBNS", os_hint = "win" }
          end
        end
        h:close()
      end
    end
  end
end

--------------------------------------------------------------------------------
-- 6. コルーチン群 (Monitor -> Analyzer -> Renderer)
--------------------------------------------------------------------------------

-- (1) Monitor Coroutine: メソッド固定 ＋ DOWN確定後60秒間隔フル検査
local function create_monitor_co(hosts, env, on_progress)
  return coroutine.create(function()
    while true do
      local t0 = os.time()
      local res = {}
      local skipped = {}

      local icmp_targets = {}
      local down_due_set = {}
      local down_probe_count = 0

      for i = 1, #hosts do
        local h = hosts[i]
        if h.state == "DOWN" then
          if h.last_down_check and (t0 - h.last_down_check) < CONFIG.down_check_interval then
            skipped[h.ip] = true
          else
            icmp_targets[#icmp_targets + 1] = h
            down_due_set[h.ip] = true
            down_probe_count = down_probe_count + 1
          end
        else
          icmp_targets[#icmp_targets + 1] = h
        end
      end

      -- [Step 1] ICMP 監視
      if #icmp_targets > 0 then
        if on_progress then on_progress("Step 1: ICMP...") end
        if env.has_fping then
          run_fping(icmp_targets, res)
          local need_ttl = {}
          for i = 1, #icmp_targets do
            local h = icmp_targets[i]
            if res[h.ip] and not h.os_checked then
              need_ttl[#need_ttl + 1] = h.ip
            end
          end
          if #need_ttl > 0 then
            if on_progress then on_progress("Step 1: TTL(" .. #need_ttl .. ")...") end
            probe_ttl_once(need_ttl, env.os, res)
          end
        else
          run_std_ping(icmp_targets, env.os, res)
        end
      end

      local full_probe_ips = {}
      local pinned_arp_ips = {}
      local pinned_tcp_tasks = {}
      local pinned_nbns_ips = {}
      local pinned_smb_tasks = {}

      for i = 1, #icmp_targets do
        local h = icmp_targets[i]
        if not res[h.ip] then
          if h.state == "INIT" or down_due_set[h.ip] then
            full_probe_ips[#full_probe_ips + 1] = h.ip
          elseif h.ever_seen then
            if h.preferred_method == "ICMP" then
              -- ICMP で成功済みのマシンは他のメソッドを完全にスキップ
            elseif h.preferred_method == "ARP" then
              pinned_arp_ips[#pinned_arp_ips + 1] = h.ip
            elseif h.preferred_method == "TCP" and h.preferred_port then
              pinned_tcp_tasks[#pinned_tcp_tasks + 1] = { ip = h.ip, port = h.preferred_port }
            elseif h.preferred_method == "NBNS" then
              pinned_nbns_ips[#pinned_nbns_ips + 1] = h.ip
            elseif h.preferred_method == "SMB" and h.preferred_port then
              pinned_smb_tasks[#pinned_smb_tasks + 1] = { ip = h.ip, port = h.preferred_port }
            end
          end
        end
      end

      local full_probe_set = {}
      for i = 1, #full_probe_ips do
        full_probe_set[full_probe_ips[i]] = true
      end

      -- [Step 2-A] ARP Cache 検出
      if CONFIG.use_arp and env.has_arping then
        local arp_targets = {}
        for i = 1, #full_probe_ips do arp_targets[#arp_targets + 1] = full_probe_ips[i] end
        for i = 1, #pinned_arp_ips do arp_targets[#arp_targets + 1] = pinned_arp_ips[i] end
        if #arp_targets > 0 then
          if on_progress then on_progress("Step 2: ARP(" .. #arp_targets .. ")...") end
          run_arp_cache_check(arp_targets, env, res)
        end
      end

      -- [Step 2-B] TCP ポート確認
      local tcp_tasks = {}
      if #CONFIG.tcp_ports > 0 then
        for i = 1, #full_probe_ips do
          local ip = full_probe_ips[i]
          if not res[ip] then
            for p_idx = 1, #CONFIG.tcp_ports do
              tcp_tasks[#tcp_tasks + 1] = { ip = ip, port = CONFIG.tcp_ports[p_idx] }
            end
          end
        end
      end
      for i = 1, #pinned_tcp_tasks do
        local t = pinned_tcp_tasks[i]
        if not res[t.ip] then
          tcp_tasks[#tcp_tasks + 1] = t
        end
      end
      if #tcp_tasks > 0 and (env.has_socket or env.has_nc) then
        if on_progress then
          local tag = (down_probe_count > 0)
            and string.format("Step 2: TCP[DOWN:%d]...", down_probe_count)
            or  string.format("Step 2: TCP(%d)...", #tcp_tasks)
          on_progress(tag)
        end
        if env.has_socket then
          run_tcp_tasks_luasocket(tcp_tasks, "TCP", nil, res)
        else
          run_tcp_tasks_nc(tcp_tasks, "TCP", nil, res, env.os)
        end
      end

      -- [Step 3] NetBIOS & SMB 試験
      local arp_os_probe = {}
      local nbns_targets = {}
      local smb_tasks = {}

      if CONFIG.use_win_probe then
        for i = 1, #icmp_targets do
          local h = icmp_targets[i]
          if full_probe_set[h.ip] then
            local r = res[h.ip]
            if not r then
              nbns_targets[#nbns_targets + 1] = h.ip
            elseif r.method == "ARP" and not h.os_checked then
              nbns_targets[#nbns_targets + 1] = h.ip
              arp_os_probe[h.ip] = true
              res[h.ip] = nil
            end
          end
        end
      end
      for i = 1, #pinned_nbns_ips do
        if not res[pinned_nbns_ips[i]] then
          nbns_targets[#nbns_targets + 1] = pinned_nbns_ips[i]
        end
      end

      -- 3-A: NetBIOS (UDP 137)
      if #nbns_targets > 0 and (env.has_socket or env.has_nmblookup) then
        if on_progress then on_progress("Step 3: NBNS(" .. #nbns_targets .. ")...") end
        run_netbios_check(nbns_targets, env, res)
      end

      -- 3-B: SMB (TCP 445 / 139)
      if CONFIG.use_win_probe and #CONFIG.smb_ports > 0 then
        for i = 1, #full_probe_ips do
          local ip = full_probe_ips[i]
          if not res[ip] then
            for p_idx = 1, #CONFIG.smb_ports do
              smb_tasks[#smb_tasks + 1] = { ip = ip, port = CONFIG.smb_ports[p_idx] }
            end
          end
        end
      end
      for i = 1, #pinned_smb_tasks do
        local t = pinned_smb_tasks[i]
        if not res[t.ip] then
          smb_tasks[#smb_tasks + 1] = t
        end
      end
      if #smb_tasks > 0 and (env.has_socket or env.has_nc) then
        if on_progress then
          local tag = (down_probe_count > 0)
            and string.format("Step 3: SMB[DOWN:%d]...", down_probe_count)
            or  string.format("Step 3: SMB(%d)...", #smb_tasks)
          on_progress(tag)
        end
        if env.has_socket then
          run_tcp_tasks_luasocket(smb_tasks, "SMB", "win", res)
        else
          run_tcp_tasks_nc(smb_tasks, "SMB", "win", res, env.os)
        end
      end

      -- NBNS/SMBに反応しなかったARP生存ホストはARP結果を復元
      for ip in pairs(arp_os_probe) do
        if not res[ip] then
          res[ip] = { rtt = nil, method = "ARP" }
        end
      end

      local elapsed = os.time() - t0
      coroutine.yield(res, elapsed, skipped)

      if elapsed < CONFIG.interval_sec then
        if on_progress then on_progress("Idle") end
        os.execute("sleep " .. tostring(CONFIG.interval_sec - elapsed))
      end
    end
  end)
end

-- (2) Analyzer Coroutine
local function create_analyzer_co(hosts)
  return coroutine.create(function(res, elapsed, skipped)
    while true do
      local now = os.time()
      local counts = { ok = 0, win = 0, warn = 0, down = 0, warn_window = 0 }

      for i = 1, #hosts do
        local h = hosts[i]

        if skipped and skipped[h.ip] then
          counts.down = counts.down + 1
          counts.warn_window = counts.warn_window + prune_warn_ts(h, now)
        else
          local entry = res[h.ip]
          local old_state = h.state

          if entry ~= nil then
            h.fail_count = 0
            h.state = "OK"
            h.method = entry.method
            h.port = entry.port
            h.ever_seen = true
            h.last_down_check = nil

            h.preferred_method = entry.method
            h.preferred_port = entry.port

            record_rtt(h, entry.rtt)

            if entry.ttl then
              h.os_type = guess_os_from_ttl(entry.ttl)
              h.os_checked = true
            elseif entry.os_hint then
              h.os_type = entry.os_hint
              h.os_checked = true
            end

            counts.ok = counts.ok + 1
            if h.os_type == "win" then
              counts.win = counts.win + 1
            end
          else
            -- [Step 4] 失敗カウント加算
            h.fail_count = h.fail_count + 1
            h.method = nil
            h.port = nil
            if h.fail_count > CONFIG.fail_threshold then
              h.state = "DOWN"
              h.last_down_check = now
              counts.down = counts.down + 1
            else
              h.state = "WARN"
              push_warn_ts(h, now)
              counts.warn = counts.warn + 1
            end
          end

          counts.warn_window = counts.warn_window + prune_warn_ts(h, now)

          if old_state ~= "INIT" and old_state ~= h.state then
            on_state_change(h, old_state, h.state)
          end
        end
      end

      res, elapsed, skipped = coroutine.yield(counts, elapsed)
    end
  end)
end

-- (3) Renderer Coroutine (画面サイズに応じた full / oct1 / oct2 自動レイアウト)
local function format_rtt_left(val, prefix)
  prefix = prefix or ""
  if not val then return "---    " end
  local s
  if val < 10 then
    s = string.format("%s%.2fms", prefix, val)
  elseif val < 100 then
    s = string.format("%s%.1fms", prefix, val)
  else
    s = string.format("%s%.0fms", prefix, val)
  end
  return string.format("%-7s", s)
end

-- addr_mode に応じたアドレス文字列を生成:
--   full : フルIP (max_ip_len 幅左詰め)
--   oct1 : 末尾 1 octet (3文字右寄せ: "  1" .. "254")
--   oct2 : 末尾 2 octet (7文字ドット揃え: "  6.1  " .. "255.254")
local function format_addr_part(h, addr_mode, max_ip_len)
  if addr_mode == "full" then
    return string.format("%-" .. max_ip_len .. "s", h.ip)
  elseif addr_mode == "oct2" then
    return string.format("%3d.%-3d", h.oct3, h.oct4)
  else
    return string.format("%3d", h.oct4)
  end
end

local function format_cell(h, mode, addr_mode, max_ip_len)
  local base_color, bold_color, result_str
  local addr_str = format_addr_part(h, addr_mode, max_ip_len)
  -- 直近WARN数（最大99）は 5文字固定幅 (" W:99" または "     ")
  local warn_str = (h.warn_recent > 0)
    and string.format(" W:%-2d", h.warn_recent)
    or  "     "

  if h.state == "OK" then
    if h.method == "ARP" or h.method == "SMB" then
      -- ARP / SMB(nc) 検出時はターミナルのデフォルト前景色（アドレス部分のみ太字）
      base_color = ""
      bold_color = ANSI.BOLD
    elseif h.os_type == "win" then
      -- Windows 推定時は水色 (Cyan)
      base_color = ANSI.CYAN
      bold_color = ANSI.B_CYAN
    else
      -- ping (ICMP) 等の通常正常時は緑 (Green)
      base_color = ANSI.GREEN
      bold_color = ANSI.B_GREEN
    end

    if mode == "compact" then
      return bold_color .. addr_str .. ANSI.RESET .. base_color .. warn_str .. ANSI.RESET
    elseif h.method == "ARP" then
      result_str = "ARP    "
    elseif h.method == "NBNS" then
      result_str = h.last_rtt and format_rtt_left(h.last_rtt, "N:") or "NBNS   "
    elseif h.method == "SMB" then
      result_str = h.last_rtt and format_rtt_left(h.last_rtt, "S:") or "SMB    "
    elseif h.method == "TCP" then
      if h.last_rtt then
        result_str = format_rtt_left(h.last_rtt, "T:")
      else
        result_str = string.format("%-7s", "TCP:" .. tostring(h.port or ""))
      end
    elseif mode == "avg" then
      local st = calc_stats(h)
      result_str = format_rtt_left(st and st.avg or nil, "~")
    else
      result_str = format_rtt_left(h.last_rtt)
    end
  elseif h.state == "WARN" then
    -- Warning 時は黄色 (Yellow)
    base_color = ANSI.YELLOW
    bold_color = ANSI.B_YELLOW
    if mode == "compact" then
      local st = string.format(" %d/%d", h.fail_count, CONFIG.fail_threshold)
      return bold_color .. addr_str .. ANSI.RESET .. base_color .. string.format("%-5s", st) .. ANSI.RESET
    else
      result_str = string.format("%-7s", string.format("%d/%d", h.fail_count, CONFIG.fail_threshold))
    end
  elseif h.state == "DOWN" then
    -- Down 時は赤 (Red)
    base_color = ANSI.RED
    bold_color = ANSI.B_RED
    if mode == "compact" then
      local st = string.format(" DN%-2d", math.min(99, h.fail_count))
      return bold_color .. addr_str .. ANSI.RESET .. base_color .. string.format("%-5s", st) .. ANSI.RESET
    else
      result_str = string.format("%-7s", string.format("DN(%d)", h.fail_count))
    end
  else
    -- scan (INIT) 時は Purple (Magenta)
    base_color = ANSI.MAGENTA
    bold_color = ANSI.B_MAGENTA
    if mode == "compact" then
      return bold_color .. addr_str .. ANSI.RESET .. base_color .. " scan" .. ANSI.RESET
    else
      result_str = "scan.. "
    end
  end

  -- アドレス（太字） + スペース2つ + 結果(7文字) + WARN(5文字)（セル間は "," で結合）
  return bold_color .. addr_str .. ANSI.RESET ..
         base_color .. "  " .. result_str .. warn_str .. ANSI.RESET
end

local function calc_cell_width(mode, addr_mode, max_ip_len)
  local addr_w
  if addr_mode == "full" then
    addr_w = max_ip_len
  elseif addr_mode == "oct2" then
    addr_w = 7
  else
    addr_w = 3
  end

  if mode == "compact" then
    return addr_w + 5 + 1 -- addr + status/warn(5) + ","(1)
  else
    return addr_w + 2 + 7 + 5 + 1 -- addr + "  "(2) + result(7) + warn(5) + ","(1)
  end
end

-- グループ付きレイアウトで必要になる総行数を計算
local function calc_grouped_rows(groups, cols, cell_width)
  local num_cols = math.max(1, math.floor((cols + 1) / cell_width))
  local total_rows = 0
  for g_idx = 1, #groups do
    local g = groups[g_idx]
    local n = #g.hosts
    -- 見出し文字列長: "[label] (999|OK:999 Win:999 WARN:999 DOWN:999)"
    local raw_len = #g.label + 2 + 37
    local snapped_len = math.ceil((raw_len + 1) / cell_width) * cell_width
    local first_row_cols = math.max(0, math.floor((cols + 1 - snapped_len) / cell_width))
    local take = math.min(n, first_row_cols)
    local remain = n - take
    total_rows = total_rows + 1 + math.ceil(remain / num_cols)
  end
  return total_rows
end

-- 画面サイズ (rows, cols) を元に full / oct1 / oct2 を自動選択
local function select_addr_layout(rows, cols, hosts, groups_24, groups_16, mode, max_ip_len)
  local forced = CONFIG.addr_mode
  if forced == "full" then
    return "full", nil
  elseif forced == "oct1" then
    return "oct1", groups_24
  elseif forced == "oct2" then
    return "oct2", groups_16
  end

  local max_body_rows = math.max(1, rows - 3)

  -- 1. フルIP表示で全ホストが1画面に収まるなら "full" を採用
  local cw_full = calc_cell_width(mode, "full", max_ip_len)
  local cols_full = math.floor((cols + 1) / cw_full)
  if cols_full >= 1 then
    local rows_full = math.ceil(#hosts / cols_full)
    if rows_full <= max_body_rows then
      return "full", nil
    end
  end

  -- 2. oct1 (/24~/32) と oct2 (/16~/24) の必要行数を比較
  local cw_oct1 = calc_cell_width(mode, "oct1", max_ip_len)
  local cw_oct2 = calc_cell_width(mode, "oct2", max_ip_len)
  local rows_oct1 = calc_grouped_rows(groups_24, cols, cw_oct1)
  local rows_oct2 = calc_grouped_rows(groups_16, cols, cw_oct2)

  -- oct1 で1画面に収まらず、かつ oct2 (/16~/24統合) のほうが多くのホストを1画面に表示できる場合は oct2
  if rows_oct1 > max_body_rows and rows_oct2 < rows_oct1 then
    return "oct2", groups_16
  end

  -- それ以外は高密度な oct1 (/24~/32)
  return "oct1", groups_24
end

local function create_renderer_co(hosts, groups_24, groups_16, env)
  local mode = CONFIG.display_mode
  local max_ip_len = 7
  for i = 1, #hosts do
    if #hosts[i].ip > max_ip_len then
      max_ip_len = #hosts[i].ip
    end
  end

  local s1 = env.has_fping and "fping" or ("ping/" .. env.os)
  local s2_parts = {}
  if CONFIG.use_arp and env.has_arping then s2_parts[#s2_parts + 1] = "arp" end
  if #CONFIG.tcp_ports > 0 and (env.has_socket or env.has_nc) then
    s2_parts[#s2_parts + 1] = "tcp"
  end
  local s3_parts = {}
  if CONFIG.use_win_probe then
    if env.has_socket or env.has_nmblookup then s3_parts[#s3_parts + 1] = "nbns" end
    if env.has_socket or env.has_nc then s3_parts[#s3_parts + 1] = "smb" end
  end

  local steps = { s1 }
  if #s2_parts > 0 then steps[#steps + 1] = table.concat(s2_parts, "+") end
  if #s3_parts > 0 then steps[#steps + 1] = table.concat(s3_parts, "+") end
  local pipeline_str = table.concat(steps, "->")

  local last_counts = { ok = 0, win = 0, warn = 0, down = 0, warn_window = 0 }
  local last_elapsed = 0
  local last_addr_mode = "auto"
  local last_net_count = #groups_24
  local cycle = 0

  local function render_header_line(status_msg)
    local spin = SPINNER[(cycle % #SPINNER) + 1]
    return string.format(
      "%spingmon%s [%s|%s:%s] %s #%d | %s | Net:%d Host:%d %sOK:%d%s(%sWin:%d%s) %sWARN:%d(%ds:%d)%s %sDOWN:%d%s | Thr:>%d Down:%ds %ds %s%s%s",
      ANSI.BOLD, ANSI.RESET, pipeline_str, mode, last_addr_mode, spin, cycle,
      os.date("%H:%M:%S"), last_net_count, #hosts,
      ANSI.GREEN, last_counts.ok, ANSI.RESET,
      ANSI.CYAN, last_counts.win, ANSI.RESET,
      ANSI.YELLOW, last_counts.warn, CONFIG.warn_window_sec, last_counts.warn_window, ANSI.RESET,
      ANSI.RED, last_counts.down, ANSI.RESET,
      CONFIG.fail_threshold, CONFIG.down_check_interval, last_elapsed,
      ANSI.MAGENTA, status_msg or "", ANSI.RESET
    )
  end

  local function update_progress(msg)
    io.write(ANSI.HOME .. render_header_line(msg) .. ANSI.CLR_EL)
    io.flush()
  end

  local co = coroutine.create(function(counts, elapsed)
    while true do
      last_counts = counts
      last_elapsed = elapsed

      local rows, cols = get_terminal_size()
      local addr_mode, active_groups = select_addr_layout(
        rows, cols, hosts, groups_24, groups_16, mode, max_ip_len
      )
      last_addr_mode = addr_mode
      last_net_count = active_groups and #active_groups or #groups_24

      local cell_width = calc_cell_width(mode, addr_mode, max_ip_len)
      local num_cols = math.max(1, math.floor((cols + 1) / cell_width))
      local header_lines = 1
      local footer_lines = 2
      local max_body_rows = math.max(1, rows - header_lines - footer_lines)

      local buf = {}
      buf[#buf + 1] = ANSI.HOME
      buf[#buf + 1] = render_header_line("") .. ANSI.CLR_EL .. "\n"

      local rendered_rows = 0
      local ov_down, ov_warn = {}, {}
      local hidden_hosts = 0

      if addr_mode == "full" then
        -- (1) フルIP表示: 見出し行なしで全ホストをIP昇順にフラット表示
        local idx = 1
        while idx <= #hosts do
          if rendered_rows < max_body_rows then
            local end_i = math.min(idx + num_cols - 1, #hosts)
            local line = {}
            for k = idx, end_i do
              line[#line + 1] = format_cell(hosts[k], mode, "full", max_ip_len)
            end
            buf[#buf + 1] = table.concat(line, ",") .. ANSI.CLR_EL .. "\n"
            idx = end_i + 1
            rendered_rows = rendered_rows + 1
          else
            for k = idx, #hosts do
              local h = hosts[k]
              hidden_hosts = hidden_hosts + 1
              if h.state == "DOWN" then
                ov_down[#ov_down + 1] = string.format("%s(%d)", h.ip, h.fail_count)
              elseif h.state == "WARN" then
                ov_warn[#ov_warn + 1] = string.format("%s(%d)", h.ip, h.fail_count)
              end
            end
            break
          end
        end
      else
        -- (2) oct1 (/24~/32) または (3) oct2 (/16~/24) グループ表示
        for g_idx = 1, #active_groups do
          local g = active_groups[g_idx]
          local g_hosts = g.hosts
          local blk_color = BLOCK_COLORS[((g_idx - 1) % #BLOCK_COLORS) + 1]

          local g_ok, g_win, g_warn, g_down = 0, 0, 0, 0
          for i = 1, #g_hosts do
            local st = g_hosts[i].state
            if st == "OK" then
              g_ok = g_ok + 1
              if g_hosts[i].os_type == "win" then g_win = g_win + 1 end
            elseif st == "WARN" then
              g_warn = g_warn + 1
            elseif st == "DOWN" then
              g_down = g_down + 1
            end
          end

          local title = string.format("[%s]", g.label)
          local summary = string.format(" (%3d|OK:%3d Win:%3d WARN:%3d DOWN:%3d)", #g_hosts, g_ok, g_win, g_warn, g_down)
          local raw_len = #title + #summary
          local snapped_len = math.ceil((raw_len + 1) / cell_width) * cell_width
          local pad_spaces = string.rep(" ", snapped_len - raw_len)
          local prefix_styled = blk_color .. title .. ANSI.RESET .. summary .. pad_spaces

          local idx = 1
          if rendered_rows < max_body_rows then
            local avail_first = cols + 1 - snapped_len
            local first_row_cols = math.max(0, math.floor(avail_first / cell_width))
            local take = math.min(#g_hosts, first_row_cols)

            if take > 0 then
              local line = {}
              for k = 1, take do
                line[#line + 1] = format_cell(g_hosts[k], mode, addr_mode, max_ip_len)
              end
              buf[#buf + 1] = prefix_styled .. table.concat(line, ",") .. ANSI.CLR_EL .. "\n"
              idx = take + 1
            else
              buf[#buf + 1] = prefix_styled .. ANSI.CLR_EL .. "\n"
            end
            rendered_rows = rendered_rows + 1
          end

          while idx <= #g_hosts do
            if rendered_rows < max_body_rows then
              local end_i = math.min(idx + num_cols - 1, #g_hosts)
              local line = {}
              for k = idx, end_i do
                line[#line + 1] = format_cell(g_hosts[k], mode, addr_mode, max_ip_len)
              end
              buf[#buf + 1] = table.concat(line, ",") .. ANSI.CLR_EL .. "\n"
              idx = end_i + 1
              rendered_rows = rendered_rows + 1
            else
              for k = idx, #g_hosts do
                local h = g_hosts[k]
                hidden_hosts = hidden_hosts + 1
                if h.state == "DOWN" then
                  ov_down[#ov_down + 1] = string.format("%s(%d)", h.ip, h.fail_count)
                elseif h.state == "WARN" then
                  ov_warn[#ov_warn + 1] = string.format("%s(%d)", h.ip, h.fail_count)
                end
              end
              break
            end
          end
        end
      end

      -- 画面外アラート (方式A)
      if hidden_hosts > 0 then
        local alert_parts = {}
        if #ov_down > 0 then
          alert_parts[#alert_parts + 1] = ANSI.RED .. "Overflow DOWN(" .. #ov_down .. "): " ..
            table.concat(ov_down, ", ", 1, math.min(#ov_down, 6)) ..
            (#ov_down > 6 and " ..." or "") .. ANSI.RESET
        end
        if #ov_warn > 0 then
          alert_parts[#alert_parts + 1] = ANSI.YELLOW .. "Overflow WARN(" .. #ov_warn .. "): " ..
            table.concat(ov_warn, ", ", 1, math.min(#ov_warn, 6)) ..
            (#ov_warn > 6 and " ..." or "") .. ANSI.RESET
        end

        if #alert_parts > 0 then
          buf[#buf + 1] = table.concat(alert_parts, " | ") .. ANSI.CLR_EL .. "\n"
        else
          buf[#buf + 1] = string.format(
            "%s... %d more hosts hidden (all OK)%s%s\n",
            ANSI.MAGENTA, hidden_hosts, ANSI.RESET, ANSI.CLR_EL
          )
        end
      end

      buf[#buf + 1] = ANSI.CLR_ED
      io.write(table.concat(buf))
      io.flush()

      cycle = cycle + 1
      counts, elapsed = coroutine.yield()
    end
  end)

  return co, update_progress
end

--------------------------------------------------------------------------------
-- 7. 引数パース & メインループ
--------------------------------------------------------------------------------
local function parse_ports(str)
  local list = {}
  for p in str:gmatch("([^,]+)") do
    local n = tonumber(p)
    if not n or n < 1 or n > 65535 then
      return nil
    end
    list[#list + 1] = math.floor(n)
  end
  return (#list > 0) and list or nil
end

local function print_usage()
  io.stderr:write([[
Usage: lua pingmon.lua [-c threshold] [-w window_sec] [-m mode] [-a addr_mode] [-p ports] [-A] [-W] <IP|CIDR> [IP|CIDR ...]

Options:
  -c <num>    DOWN判定の閾値 (失敗カウントがこの値を超えたらDOWN, デフォルト: 5)
  -w <sec>    WARNING回数を集計する直近時間窓 (デフォルト: 600秒)
  -m <mode>   表示モード (デフォルト: rtt)
                rtt     : アドレス(太字)・RTT/検出手段・直近WARNING数(最大99)を表示
                avg     : アドレス(太字)・過去100発平均RTT・直近WARNING数を表示
                compact : アドレスと状態のみの高密度表示
  -a <mode>   アドレス表記とグルーピング (デフォルト: auto)
                auto    : 画面サイズに応じて full / oct1 / oct2 を自動選択
                full    : IP Address をフル表示
                oct1    : /24〜/32 単位でまとめて末尾 1 octet のみ表示
                oct2    : /16〜/24 単位でまとめて末尾 2 octet を表示
  -p <ports>  TCP確認ポートをカンマ区切りで指定 (デフォルト: 22,80,443,3389)
  -A          ARP Cache 検出を無効化
  -W          NetBIOS / SMB 試験を無効化
  -h          このヘルプを表示
]])
end

local function main(args)
  local targets = {}
  local i = 1
  while i <= #args do
    local a = args[i]
    if a == "-h" or a == "--help" then
      print_usage()
      os.exit(0)
    elseif a == "-c" then
      i = i + 1
      local val = tonumber(args[i])
      if not val or val < 0 then
        io.stderr:write("Error: -c requires a non-negative integer\n")
        os.exit(1)
      end
      CONFIG.fail_threshold = math.floor(val)
    elseif a == "-w" then
      i = i + 1
      local val = tonumber(args[i])
      if not val or val < 1 then
        io.stderr:write("Error: -w requires a positive integer (seconds)\n")
        os.exit(1)
      end
      CONFIG.warn_window_sec = math.floor(val)
    elseif a == "-m" then
      i = i + 1
      local mode = args[i]
      if mode ~= "rtt" and mode ~= "avg" and mode ~= "compact" then
        io.stderr:write("Error: -m must be one of 'rtt', 'avg', or 'compact'\n")
        os.exit(1)
      end
      CONFIG.display_mode = mode
    elseif a == "-a" then
      i = i + 1
      local amode = args[i]
      if amode ~= "auto" and amode ~= "full" and amode ~= "oct1" and amode ~= "oct2" then
        io.stderr:write("Error: -a must be one of 'auto', 'full', 'oct1', or 'oct2'\n")
        os.exit(1)
      end
      CONFIG.addr_mode = amode
    elseif a == "-p" then
      i = i + 1
      local ports = args[i] and parse_ports(args[i])
      if not ports then
        io.stderr:write("Error: -p requires comma-separated valid TCP ports (e.g. 22,80,3389)\n")
        os.exit(1)
      end
      CONFIG.tcp_ports = ports
    elseif a == "-A" then
      CONFIG.use_arp = false
    elseif a == "-W" then
      CONFIG.use_win_probe = false
    else
      targets[#targets + 1] = a
    end
    i = i + 1
  end

  if #targets == 0 then
    print_usage()
    os.exit(1)
  end

  -- CIDR展開・重複除去・2種類のグループ構築 (/24~/32用 と /16~/24用)
  local ip_set = {}
  local g24_ctx = { map = {}, list = {} }
  local g16_ctx = { map = {}, list = {} }
  for _, spec in ipairs(targets) do
    local ok, err = expand_target(spec, ip_set, g24_ctx, g16_ctx)
    if not ok then
      io.stderr:write("Error: " .. err .. "\n")
      os.exit(1)
    end
  end

  local sorted_ints = {}
  for ip_int in pairs(ip_set) do
    sorted_ints[#sorted_ints + 1] = ip_int
  end
  table.sort(sorted_ints)

  local hosts = {}
  local ip_to_host = {}
  for idx, ip_int in ipairs(sorted_ints) do
    local h = create_host(ip_int)
    hosts[idx] = h
    ip_to_host[ip_int] = h
  end

  local groups_24 = finalize_groups(g24_ctx, ip_to_host)
  local groups_16 = finalize_groups(g16_ctx, ip_to_host)
  local env = detect_env()

  -- コルーチンパイプライン構築
  local renderer_co, update_progress = create_renderer_co(hosts, groups_24, groups_16, env)
  local monitor_co  = create_monitor_co(hosts, env, update_progress)
  local analyzer_co = create_analyzer_co(hosts)

  -- 初回画面クリア ＆ 初期画面（scan..状態）を即座に描画
  io.write("\27[2J" .. ANSI.HOME)
  io.flush()
  local ok0, err0 = coroutine.resume(renderer_co, { ok = 0, win = 0, warn = 0, down = 0, warn_window = 0 }, 0)
  if not ok0 then error(err0) end

  -- メインディスパッチャ（Ctrl+C中断時はトレースを出さずに終了）
  local run_ok, run_err = pcall(function()
    while true do
      local ok1, res, elapsed, skipped = coroutine.resume(monitor_co)
      if not ok1 then error(res) end

      local ok2, counts, el = coroutine.resume(analyzer_co, res, elapsed, skipped)
      if not ok2 then error(counts) end

      local ok3, err3 = coroutine.resume(renderer_co, counts, el)
      if not ok3 then error(err3) end
    end
  end)

  io.write(ANSI.RESET .. "\n")
  io.flush()
  if not run_ok and not tostring(run_err):match("interrupted") then
    io.stderr:write("Error: " .. tostring(run_err) .. "\n")
    os.exit(1)
  end
end

main(arg)