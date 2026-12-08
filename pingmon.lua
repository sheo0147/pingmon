#!/usr/bin/env lua
-- pingmon.lua - Lightweight IPv4 Ping Monitor (Pure Lua 5.1-5.4)
-- Usage: lua pingmon.lua [-c threshold] [-m rtt|avg|compact] <IP|CIDR> [IP|CIDR ...]

--------------------------------------------------------------------------------
-- 1. 定数・設定
--------------------------------------------------------------------------------
local CONFIG = {
  fail_threshold = 5,     -- この回数を超えたら DOWN (デフォルト: 6回目でDOWN)
  timeout_sec    = 1,     -- タイムアウト (秒)
  interval_sec   = 1,     -- 送出間隔 (秒)
  rtt_history    = 100,   -- 保持する過去RTTの件数
  ping_batch     = 100,   -- 標準pingフォールバック時の同時実行バッチ数
  display_mode   = "rtt", -- 表示モード: "rtt", "avg", "compact"
}

local ANSI = {
  RESET  = "\27[0m",
  BOLD   = "\27[1m",
  RED    = "\27[31m",
  GREEN  = "\27[32m",
  YELLOW = "\27[33m",
  CYAN   = "\27[36m",
  DIM    = "\27[2m",
  HOME   = "\27[H",
  CLR_ED = "\27[J",
  CLR_EL = "\27[K",
}

local SPINNER = { "|", "/", "-", "\\" }

--------------------------------------------------------------------------------
-- 2. 環境検出 (OS / fping / ターミナルサイズ)
--------------------------------------------------------------------------------
local function exec_capture(cmd)
  local h = io.popen(cmd)
  if not h then return "" end
  local out = h:read("*a") or ""
  h:close()
  return out
end

local function detect_env()
  local os_name = exec_capture("uname -s 2>/dev/null"):gsub("%s+", "")
  local fping_path = exec_capture("command -v fping 2>/dev/null"):gsub("%s+", "")
  return {
    os = os_name,
    has_fping = (fping_path ~= ""),
  }
end

local function get_terminal_size()
  local out = exec_capture("stty size 2>/dev/null")
  local rows, cols = out:match("(%d+)%s+(%d+)")
  return tonumber(rows) or 24, tonumber(cols) or 80
end

--------------------------------------------------------------------------------
-- 3. IPv4 / CIDR 展開 (Lua 5.1-5.4 互換の算術演算)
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

local function expand_target(spec, ip_set)
  local ip_str, prefix_str = spec:match("^([^/]+)/(%d+)$")
  if not ip_str then
    local n = ip_to_int(spec)
    if not n then return false, "Invalid IP: " .. tostring(spec) end
    ip_set[n] = true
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
  end
  return true
end

--------------------------------------------------------------------------------
-- 4. ホスト状態管理 & RTT統計 (過去100発リングバッファ)
--------------------------------------------------------------------------------
local function create_host(ip_int)
  return {
    ip_int     = ip_int,
    ip         = int_to_ip(ip_int),
    state      = "INIT", -- INIT, OK, WARN, DOWN
    fail_count = 0,
    last_rtt   = nil,
    rtts       = {},
    rtt_idx    = 0,
    rtt_count  = 0,
  }
end

local function record_rtt(host, rtt)
  host.last_rtt = rtt
  host.rtt_idx = (host.rtt_idx % CONFIG.rtt_history) + 1
  host.rtts[host.rtt_idx] = rtt
  if host.rtt_count < CONFIG.rtt_history then
    host.rtt_count = host.rtt_count + 1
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
-- 5. Ping 実行バックエンド (fping 優先 / 標準 ping フォールバック)
--------------------------------------------------------------------------------
local function run_fping(hosts)
  local results = {}
  local ip_list = {}
  for i = 1, #hosts do
    ip_list[i] = hosts[i].ip
  end
  local cmd = string.format(
    "fping -e -r 0 -t %d 2>&1 << 'EOF'\n%s\nEOF",
    CONFIG.timeout_sec * 1000,
    table.concat(ip_list, "\n")
  )
  local h = io.popen(cmd)
  if not h then return results end
  for line in h:lines() do
    local ip, rtt = line:match("^([%d%.]+)%s+is%s+alive%s+%(([%d%.]+)%s*ms%)")
    if ip and rtt then
      results[ip] = tonumber(rtt)
    end
  end
  h:close()
  return results
end

local function run_std_ping(hosts, os_name)
  local results = {}
  local timeout_opt
  if os_name == "Linux" then
    timeout_opt = string.format("-W %d", CONFIG.timeout_sec)
  else
    -- FreeBSD / macOS (Darwin)
    timeout_opt = string.format("-W %d", CONFIG.timeout_sec * 1000)
  end

  local total = #hosts
  for start_i = 1, total, CONFIG.ping_batch do
    local end_i = math.min(start_i + CONFIG.ping_batch - 1, total)
    local cmds = {}
    for i = start_i, end_i do
      local ip = hosts[i].ip
      cmds[#cmds + 1] = string.format(
        "(out=$(ping -c 1 %s %s 2>/dev/null) && printf 'OK %s %%s\\n' \"$(echo \"$out\" | tr '\\n' ' ')\") &",
        timeout_opt, ip, ip
      )
    end
    cmds[#cmds + 1] = "wait"

    local h = io.popen(table.concat(cmds, "\n"))
    if h then
      for line in h:lines() do
        local ip = line:match("^OK%s+([%d%.]+)%s+")
        local rtt = line:match("time[=<]([%d%.]+)")
        if ip then
          results[ip] = tonumber(rtt) or 0.0
        end
      end
      h:close()
    end
  end
  return results
end

--------------------------------------------------------------------------------
-- 6. コルーチン群 (Monitor -> Analyzer -> Renderer)
--------------------------------------------------------------------------------

-- (1) Monitor Coroutine
local function create_monitor_co(hosts, env)
  return coroutine.create(function()
    while true do
      local t0 = os.time()
      local res
      if env.has_fping then
        res = run_fping(hosts)
      else
        res = run_std_ping(hosts, env.os)
      end
      local elapsed = os.time() - t0
      coroutine.yield(res, elapsed)

      if elapsed < CONFIG.interval_sec then
        os.execute("sleep " .. tostring(CONFIG.interval_sec - elapsed))
      end
    end
  end)
end

-- (2) Analyzer Coroutine
local function create_analyzer_co(hosts)
  return coroutine.create(function(res, elapsed)
    while true do
      local counts = { ok = 0, warn = 0, down = 0 }
      for i = 1, #hosts do
        local h = hosts[i]
        local rtt = res[h.ip]
        local old_state = h.state

        if rtt ~= nil then
          h.fail_count = 0
          h.state = "OK"
          record_rtt(h, rtt)
          counts.ok = counts.ok + 1
        else
          h.fail_count = h.fail_count + 1
          if h.fail_count > CONFIG.fail_threshold then
            h.state = "DOWN"
            counts.down = counts.down + 1
          else
            h.state = "WARN"
            counts.warn = counts.warn + 1
          end
        end

        if old_state ~= "INIT" and old_state ~= h.state then
          on_state_change(h, old_state, h.state)
        end
      end

      res, elapsed = coroutine.yield(counts, elapsed)
    end
  end)
end

-- (3) Renderer Coroutine
local function format_rtt_str(val, prefix)
  prefix = prefix or ""
  if not val then return "    ---" end
  local s
  if val < 10 then
    s = string.format("%s%.2fms", prefix, val)
  elseif val < 100 then
    s = string.format("%s%.1fms", prefix, val)
  else
    s = string.format("%s%.0fms", prefix, val)
  end
  return string.format("%8s", s)
end

local function format_cell(h, mode, ip_width, cell_width)
  local color, icon, suffix
  local is_mb_icon = true

  if h.state == "OK" then
    color = ANSI.GREEN
    icon = "●"
    if mode == "compact" then
      suffix = ""
    elseif mode == "avg" then
      local st = calc_stats(h)
      suffix = " " .. format_rtt_str(st and st.avg or nil, "~")
    else
      -- mode == "rtt"
      suffix = " " .. format_rtt_str(h.last_rtt)
    end
  elseif h.state == "WARN" then
    color = ANSI.YELLOW
    icon = "▲"
    if mode == "compact" then
      suffix = string.format("(%d)", h.fail_count)
    else
      suffix = string.format(" %8s", string.format("%d/%d", h.fail_count, CONFIG.fail_threshold))
    end
  elseif h.state == "DOWN" then
    color = ANSI.RED
    icon = "✖"
    if mode == "compact" then
      suffix = string.format("(%d)", h.fail_count)
    else
      suffix = string.format(" %8s", string.format("DN(%d)", h.fail_count))
    end
  else
    color = ANSI.CYAN
    icon = "?"
    is_mb_icon = false
    suffix = (mode == "compact") and "" or "      ..."
  end

  local ip_part
  if mode == "compact" then
    ip_part = h.ip
  else
    ip_part = string.format("%-" .. ip_width .. "s", h.ip)
  end

  local text = icon .. " " .. ip_part .. suffix
  local visible_len = #text - (is_mb_icon and 2 or 0)
  local pad = cell_width - visible_len
  if pad < 1 then pad = 1 end
  return color .. text .. ANSI.RESET .. string.rep(" ", pad)
end

local function create_renderer_co(hosts, env)
  -- 監視対象IPの最大文字数を事前計算
  local max_ip_len = 7
  for i = 1, #hosts do
    if #hosts[i].ip > max_ip_len then
      max_ip_len = #hosts[i].ip
    end
  end

  local mode = CONFIG.display_mode
  local cell_width
  if mode == "compact" then
    -- 例: "✖ 192.168.100.254(99)  "
    cell_width = max_ip_len + 8
  else
    -- 例: "● 192.168.100.254  ~12.3ms  " (icon 1 + sp 1 + ip + sp 1 + rtt 8 + pad 2)
    cell_width = max_ip_len + 13
  end

  return coroutine.create(function(counts, elapsed)
    local backend = env.has_fping and "fping" or ("ping/" .. env.os)
    local cycle = 0

    while true do
      cycle = cycle + 1
      local spin = SPINNER[((cycle - 1) % #SPINNER) + 1]
      local rows, cols = get_terminal_size()
      local num_cols = math.max(1, math.floor(cols / cell_width))
      local header_lines = 2
      local footer_lines = 2
      local max_grid_rows = math.max(1, rows - header_lines - footer_lines)
      local max_visible = num_cols * max_grid_rows

      local buf = {}
      buf[#buf + 1] = ANSI.HOME

      -- ヘッダー
      local header = string.format(
        "%spingmon%s [%s|%s] %s #%d | %s | Total:%d %sOK:%d%s %sWARN:%d%s %sDOWN:%d%s | Thr:>%d %ds",
        ANSI.BOLD, ANSI.RESET, backend, mode, spin, cycle,
        os.date("%H:%M:%S"), #hosts,
        ANSI.GREEN, counts.ok, ANSI.RESET,
        ANSI.YELLOW, counts.warn, ANSI.RESET,
        ANSI.RED, counts.down, ANSI.RESET,
        CONFIG.fail_threshold, elapsed
      )
      buf[#buf + 1] = header .. ANSI.CLR_EL .. "\n"
      buf[#buf + 1] = string.rep("-", math.min(cols, 120)) .. ANSI.CLR_EL .. "\n"

      -- マルチカラム一覧 (IP昇順・横方向流し込み)
      local visible_count = math.min(#hosts, max_visible)
      local grid_rows = math.ceil(visible_count / num_cols)
      for r = 0, grid_rows - 1 do
        local line = {}
        for c = 0, num_cols - 1 do
          local idx = r * num_cols + c + 1
          if idx <= visible_count then
            line[#line + 1] = format_cell(hosts[idx], mode, max_ip_len, cell_width)
          end
        end
        buf[#buf + 1] = table.concat(line) .. ANSI.CLR_EL .. "\n"
      end

      -- 画面外アラート (方式A)
      if #hosts > max_visible then
        local ov_down, ov_warn = {}, {}
        for i = max_visible + 1, #hosts do
          local h = hosts[i]
          if h.state == "DOWN" then
            ov_down[#ov_down + 1] = string.format("%s(%d)", h.ip, h.fail_count)
          elseif h.state == "WARN" then
            ov_warn[#ov_warn + 1] = string.format("%s(%d)", h.ip, h.fail_count)
          end
        end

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
            ANSI.CYAN, #hosts - max_visible, ANSI.RESET, ANSI.CLR_EL
          )
        end
      end

      buf[#buf + 1] = ANSI.CLR_ED
      io.write(table.concat(buf))
      io.flush()

      counts, elapsed = coroutine.yield()
    end
  end)
end

--------------------------------------------------------------------------------
-- 7. 引数パース & メインループ
--------------------------------------------------------------------------------
local function print_usage()
  io.stderr:write([[
Usage: lua pingmon.lua [-c threshold] [-m mode] <IP|CIDR> [IP|CIDR ...]
Options:
  -c <num>   DOWN判定の閾値 (失敗カウントがこの値を超えたらDOWN, デフォルト: 5)
  -m <mode>  表示モード (デフォルト: rtt)
               rtt     : 直近のRTTを表示
               avg     : 過去100発の平均RTTを表示
               compact : IPアドレスのみの高密度表示
  -h         このヘルプを表示

Example:
  lua pingmon.lua 192.168.1.0/24
  lua pingmon.lua -m avg -c 3 192.168.10.0/24 10.0.0.1
  lua pingmon.lua -m compact 10.0.0.0/22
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
    elseif a == "-m" then
      i = i + 1
      local mode = args[i]
      if mode ~= "rtt" and mode ~= "avg" and mode ~= "compact" then
        io.stderr:write("Error: -m must be one of 'rtt', 'avg', or 'compact'\n")
        os.exit(1)
      end
      CONFIG.display_mode = mode
    else
      targets[#targets + 1] = a
    end
    i = i + 1
  end

  if #targets == 0 then
    print_usage()
    os.exit(1)
  end

  -- CIDR展開・重複除去・IP昇順ソート
  local ip_set = {}
  for _, spec in ipairs(targets) do
    local ok, err = expand_target(spec, ip_set)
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
  for idx, ip_int in ipairs(sorted_ints) do
    hosts[idx] = create_host(ip_int)
  end

  local env = detect_env()

  -- コルーチンパイプライン構築
  local monitor_co  = create_monitor_co(hosts, env)
  local analyzer_co = create_analyzer_co(hosts)
  local renderer_co = create_renderer_co(hosts, env)

  -- 初回画面クリア
  io.write("\27[2J" .. ANSI.HOME)
  io.flush()

  -- メインディスパッチャ
  while true do
    local ok1, res, elapsed = coroutine.resume(monitor_co)
    if not ok1 then error(res) end

    local ok2, counts, el = coroutine.resume(analyzer_co, res, elapsed)
    if not ok2 then error(counts) end

    local ok3, err3 = coroutine.resume(renderer_co, counts, el)
    if not ok3 then error(err3) end
  end
end

main(arg)