# pingmon

**`pingmon`** is a lightweight, zero-dependency (pure Lua 5.1–5.4) stateful IPv4 host monitor designed for event operations, data center bring-ups, and rapid network troubleshooting (from 10 to 1,000+ hosts).  
**`pingmon`** は、イベント運用、データセンター構築、ネットワーク障害の迅速な切り分け（10台〜1,000台以上）向けに設計された、外部ライブラリ不要（純粋な Lua 5.1〜5.4 で動作）の軽量・ステートフル IPv4 ホスト監視ツールです。

It cascades through **ICMP → ARP Cache / TCP → NetBIOS / SMB** to detect hosts even when ICMP is blocked by host firewalls (such as Windows Defender), automatically infers Windows hosts, and adapts its terminal layout to your screen size in real time.  
**ICMP → ARP キャッシュ / TCP → NetBIOS / SMB** の 4 段階カスケード検査により、Windows Defender 等のホストファイアウォールで ICMP が遮断されている端末も確実に生存検出します。また、Windows ホストの自動推測や、ターミナルの画面サイズに応じたレイアウトのリアルタイム自動切替を備えています。

---

## Key Features / 主な特徴

* **Stateful 4-Stage Cascade Probing / ステートフル 4 段階カスケード監視:**
  1. **ICMP:** Uses `fping` (if installed) or falls back to parallel OS `ping`.  
     `fping`（導入済みの場合）または OS 標準 `ping` の並列実行で高速に疎通確認します。
  2. **ARP Cache & TCP:** For ICMP-unresponsive hosts, checks L2 reachability via `arping` + `arp -an` and probes common TCP ports (`22, 80, 443, 3389`).  
     ICMP に応答しないホストに対し、`arping` + `arp -an` による L2 レベルの到達確認と、主要 TCP ポート（`22, 80, 443, 3389`）への接続試験を行います。
  3. **NetBIOS & SMB:** Probes UDP `137` (NBSTAT) and TCP `445, 139` to catch Windows machines with strict firewalls.  
     UDP `137`（NBSTAT）および TCP `445, 139` を試験し、ファイアウォールが有効な Windows 端末を検出します。
  4. **Failure Tracking / 失敗判定:** Increments failure counts only when all stages fail.  
     すべての方式で応答がない場合のみ失敗カウントを加算します。

* **Smart Method Pinning & Low Overhead / メソッド固定と低負荷設計:**
  * Once a host responds via ICMP (or another method), `pingmon` pins that method and skips upper-layer probes on subsequent cycles.  
    一度 ICMP 等で応答が確認されたホストはその検出手段を記憶（固定）し、以降のサイクルでは上位レイヤーの不要なプローブをスキップします。
  * Once a host is confirmed `DOWN`, re-probing throttles to **once every 60 seconds** with a full cascade check to detect recovery without flooding the network.  
    `DOWN` が確定したホストは、ネットワークに負荷をかけないよう再検査間隔を **60 秒に 1 回** に自動調整し、フルカスケード検査で復旧を監視します。

* **Automatic Windows Host Identification / Windows ホストの自動判別:**
  * Infers Windows hosts via ICMP initial TTL (`65–128`), NetBIOS responses, or Windows-specific ports (`135, 3389, 5985, 5986`).  
    ICMP の初期 TTL 値（`65〜128`）、NetBIOS 応答、Windows 固有ポート（`135, 3389, 5985, 5986`）の応答から Windows 端末を自動推測します。

* **Rolling 600-Second `WARNING` Counter / 直近 600 秒の `WARNING` カウンター:**
  * Tracks transient packet drops per host over a sliding 600-second window (`W:1` .. `W:99`) so intermittent network flaps remain visible even after recovery.  
    スライディングウィンドウ方式で過去 600 秒以内のパケットロス回数をホストごとに集計（`W:1` 〜 `W:99`）し、一時的な瞬断や不安定な端末を復旧後も把握できます。

* **Terminal-Size Adaptive Layout (`-a auto`) / 画面サイズ連動アダプティブレイアウト:**
  * Automatically switches between **Full IP** (`full`), **Last 1 Octet** (`oct1`, grouped by `/24`–`/32`), and **Last 2 Octets** (`oct2`, grouped by `/16`–`/24`) whenever you resize your terminal window.  
    ターミナルのウィンドウサイズ変更に追従し、**フル IP 表示**（`full`）、**末尾 1 オクテット表示**（`oct1`: `/24`〜`/32` 単位）、**末尾 2 オクテット表示**（`oct2`: `/16`〜`/24` 単位）を自動的に切り替えます。

---

## Requirements / 動作要件

* **OS:** FreeBSD, Linux (Debian/Ubuntu, etc.), or macOS (Darwin)
* **Runtime / ランタイム:** Lua `5.1`, `5.2`, `5.3`, or `5.4` (no external Lua modules required / 標準ライブラリのみで動作)
* **Optional Accelerators & Backends / 推奨・オプションツール:**
  * `fping` — Recommended for fast batch ICMP sweeps / 大規模ネットワークでの高速な一括 ICMP 監視に推奨
  * `LuaSocket` (`socket`) — Enables pure-Lua non-blocking TCP & NetBIOS UDP probes without spawning subshells / サブシェルを起動せず Lua 単体で非同期 TCP / NetBIOS UDP 監視を実行可能
  * `arping` — Enables L2 ARP cache detection on local subnets / ローカルセグメント内の L2 ARP キャッシュ検出を有効化
  * `nc` / `nmblookup` — Used automatically as fallbacks when `LuaSocket` is not installed / `LuaSocket` 未導入時のフォールバックとして自動利用

---

## Quick Start / クイックスタート

```sh
# Monitor a single /24 subnet with default settings
# デフォルト設定で /24 サブネットを監視
lua pingmon.lua 172.16.6.0/24

# Monitor multiple CIDR blocks and individual IPs
# 複数の CIDR ブロックと個別 IP を同時に監視
lua pingmon.lua 172.16.6.0/24 10.2.255.0/26 10.2.255.64/26 192.168.1.1

# High-density compact mode with a stricter DOWN threshold (3 failures)
# 高密度コンパクト表示・DOWN 閾値を 3 回に設定して監視
lua pingmon.lua -c 3 -m compact 172.16.0.0/22
```

Press `Ctrl+C` at any time to exit cleanly.  
終了時は `Ctrl+C` でクリーンに終了します。

---

## Command-Line Options / コマンドラインオプション

```sh
lua pingmon.lua [-c threshold] [-w window_sec] [-m mode] [-a addr_mode] [-p ports] [-A] [-W] <IP|CIDR> [IP|CIDR ...]
```

| Option | Description / 説明 | Default / デフォルト |
| :--- | :--- | :--- |
| `-c <num>` | Failure threshold before marking a host `DOWN` (marks `DOWN` when failures exceed `<num>`)<br>`DOWN` 判定の閾値（失敗回数が `<num>` を**超えた**場合に `DOWN` と判定） | `5` (DOWN on 6th fail / 6回目の失敗で DOWN) |
| `-w <sec>` | Sliding time window (in seconds) for counting recent `WARNING` events<br>直近 `WARNING` 回数を集計する時間窓（秒） | `600` |
| `-m <mode>` | Cell display mode: `rtt` (latest RTT/method), `avg` (100-sample average RTT), `compact` (dense view)<br>セル表示モード: `rtt`（直近 RTT/手段）、`avg`（過去100発平均 RTT）、`compact`（高密度表示） | `rtt` |
| `-a <mode>` | Address grouping & format: `auto`, `full`, `oct1` (`/24`–`/32`), `oct2` (`/16`–`/24`)<br>アドレス表記とグルーピング: `auto`、`full`、`oct1`（`/24`〜`/32`）、`oct2`（`/16`〜`/24`） | `auto` |
| `-p <ports>` | Comma-separated TCP ports for Step 2 fallback probing<br>Step 2 のフォールバック確認に使用する TCP ポート（カンマ区切り） | `22,80,443,3389` |
| `-A` | Disable Step 2 ARP cache detection (`arping`)<br>Step 2 の ARP キャッシュ検出（`arping`）を無効化 | Enabled (if `arping` exists)<br>有効（`arping` 存在時） |
| `-W` | Disable Step 3 NetBIOS / SMB probing<br>Step 3 の NetBIOS / SMB 試験を無効化 | Enabled / 有効 |
| `-h`, `--help` | Show usage help and exit / ヘルプを表示して終了 | — |

---

## Reading the Display / 画面の見方

### Color Legend / カラー凡例

| Color / 表示色 | Status / 状態 | Meaning / 意味 |
| :--- | :--- | :--- |
| **Green / 緑** | `OK` (ICMP / TCP) | Host is up (UNIX, network equipment, or non-Windows).<br>正常稼働中（UNIX 系、ネットワーク機器、その他）。 |
| **Cyan / 水色** | `OK` (Windows) | Host is up and inferred to be **Windows** (TTL `65–128`, NBNS, RDP, WinRM, etc.).<br>正常稼働中かつ **Windows** と推定（TTL `65〜128`、NBNS、RDP、WinRM 等）。 |
| **Default FG / 標準前景色** | `OK` (ARP / SMB) | Host responded via L2 ARP cache or SMB (`445`/`139`) with bold IP digits.<br>L2 ARP キャッシュまたは SMB（`445`/`139`）で生存確認済み（アドレス部のみ太字）。 |
| **Yellow / 黄色** | `WARN` | Consecutive misses between `1` and `threshold` (e.g., `3/5`).<br>連続失敗回数が `1` 〜閾値以内（例: `3/5`）。 |
| **Red / 赤** | `DOWN` | Consecutive misses exceeded `threshold` (e.g., `DN(8)`). Re-checked every 60s.<br>連続失敗回数が閾値を超過（例: `DN(8)`）。確定後は 60 秒間隔で再検査。 |
| **Purple / 紫** | `INIT` (`scan..`) | Initial scan in progress. / 初回スキャン実行中。 |

### Cell Format (`rtt` mode) / セル表示フォーマット

Each host entry is formatted as `<Address>  <Result/Status> <Recent Warnings>`:  
各ホストは `<アドレス>  <結果/状態> <直近WARNING数>` の形式で表示されます：

```text
  2  4.33ms     ,  3  ARP        ,  4  T:1.25ms   ,  5  N:0.80ms   , 10  0.85ms W:2 , 11  3/5    W:3 ,  1  DN(8)  W:5
```

* `4.33ms` — ICMP round-trip time / ICMP の往復応答時間（RTT）
* `ARP` — Detected via ARP cache / ARP キャッシュにより生存検出
* `T:1.25ms` — Detected via TCP port connect (`LuaSocket` RTT) / TCP ポート接続により検出（`LuaSocket` 使用時は RTT を表示）
* `N:0.80ms` — Detected via NetBIOS (UDP `137`) / NetBIOS（UDP `137`）により検出
* `S:1.10ms` / `SMB` — Detected via SMB (`445` / `139`) / SMB（`445` / `139`）により検出
* `W:2` — Number of `WARNING` occurrences within the last 600 seconds (capped at `W:99`) / 直近 600 秒以内の `WARNING` 発生回数（上限 `W:99`）
* `3/5` — Current consecutive failures (`WARN`) / 現在の連続失敗回数（`WARN`）
* `DN(8)` — Host is `DOWN` with 8 total consecutive failures / `DOWN` 状態（連続失敗 8 回目）

---

## Documentation / 詳細仕様書

For detailed internal architecture, state transition diagrams, and data structures, see [`pingmon.md`](pingmon.md).  
内部アーキテクチャ、状態遷移図、データ構造などの詳細については [`pingmon.md`](pingmon.md) を参照してください。