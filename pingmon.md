# `pingmon` 仕様書

イベント運用時などに、提供サーバーやネットワーク機器（10台〜1000台規模）の死活（ICMP / ARP / TCP / NetBIOS / SMB）をリアルタイム監視するための軽量CLIツール。Windows系ホストの自動判別およびターミナルサイズに応じたアダプティブ表示に対応する。

---

## 1. 動作環境・前提

| 項目 | 仕様 |
| :--- | :--- |
| **対応OS** | FreeBSD（主対象）, Linux (Debian/Ubuntu), macOS (Darwin) |
| **実行環境** | Lua 5.1 〜 5.4（標準ライブラリのみで動作 / LuaSocket導入時はTCP・NetBIOS監視をLua単体で実行） |
| **プロトコル** | IPv4（IPv6は将来拡張） |
| **監視バックエンド** | **ICMP:** `fping` 優先 / 未導入時は OS標準 `ping`<br>**ARP:** `arping` + `arp -an`（`arping` 存在時に自動有効）<br>**TCP / SMB:** `LuaSocket` 優先 / 未導入時は OS標準 `nc`（macOSでは `-G 1` タイムアウト自動付与）<br>**NetBIOS:** `LuaSocket` (UDP 137 NBSTAT) 優先 / 未導入時は `nmblookup` |

---

## 2. システムアーキテクチャ

Luaのコルーチンを用いた3段パイプライン（プロデューサー／コンシューマー型）で、1秒サイクルの監視・解析・描画を制御する。

```mermaid
flowchart LR
    subgraph Main["Main Dispatcher (1秒サイクル)"]
        direction LR
        M["Monitor Coroutine<br/>(ステートフル・カスケード監視)"]
        A["Analyzer Coroutine<br/>(状態遷移・OS判定・RTT/WARN統計)"]
        R["Renderer Coroutine<br/>(画面サイズ連動アダプティブ描画)"]
    end

    CLI["CLI引数<br/>(IP/CIDR, -c, -w, -m, -a, -p, -A, -W)"] --> Expand["CIDR展開・重複除去<br/>/24 & /16 グループ構築"]
    Expand --> Main

    M -->|"(res, elapsed, skipped)"| A
    A -->|"(counts, elapsed)"| R
    R -->|"yield"| M

    M -.->|"Step 1"| ICMP["ICMP (fping / ping)"]
    M -.->|"Step 2"| L2TCP["ARP Cache / TCP Ports"]
    M -.->|"Step 3"| WIN["NetBIOS (UDP 137) / SMB (445,139)"]
    A -.->|"状態変化時フック"| Hook["on_state_change()<br/>(将来: TSVログ出力)"]
```

### ステートフル・カスケード監視と負荷最適化仕様
初回（`INIT`）および `DOWN` 確定後の定期再検査時にのみ多段階フォールバックを実行し、一度生存が確認されたホストはその検出メソッドを記憶して以降の無駄なプローブをスキップする。

1. **通常時（`OK` / `WARN`）のメソッド固定:**
   * 一度 `ICMP` で成功したホスト（`preferred_method == "ICMP"`）は、**`DOWN` 状態にならない限り他のメソッド（ARP / TCP / NetBIOS / SMB）の試験をすべてスキップ**する。
   * `TCP` や `SMB` 等で確定したホストも、確定済みメソッド・ポート（＋ICMP復旧確認）のみを実行する。
2. **`DOWN` 確定後の60秒間隔フル検査:**
   * 連続失敗数が閾値を超えて `DOWN` が確定したホストは、以降の検査を **60秒に1回** の間隔に間引く（待機中は `DOWN` 状態と失敗カウントを維持）。
   * 60秒経過したサイクルで、その `DOWN` ホストだけを対象に全ステップ（ICMP → ARP → TCP → NetBIOS → SMB）のフル検査を実行する。
3. **4段階カスケード検査フロー:**
   * **Step 1 (ICMP):** `fping`（またはOS標準 `ping`）で疎通とRTTを取得。応答の TTL 値から OS を自動判別する（`fping` 利用時は初回応答ホストのみ `ping -c 1` で TTL を1回取得）。
   * **Step 2 (ARP Cache & TCP):** ICMP未応答ホストに対し、`arping` + `arp -an` による L2 ARP キャッシュ確認、および指定 TCP ポート群（デフォルト: `22, 80, 443, 3389`）への接続試験を行う。
   * **Step 3 (NetBIOS & SMB):** Step 2 でも未応答のホスト（および ARP のみで OS 未確定のホスト）に対し、NetBIOS (UDP 137 NBSTAT) と SMB (TCP `445, 139`) を試験する。
   * **Step 4 (失敗判定):** 全方式で無応答の場合に失敗カウントを加算する。

---

## 3. コマンドライン引数

設定ファイルは使用せず、すべてコマンドライン引数で指定する。

```sh
lua pingmon.lua [-c threshold] [-w window_sec] [-m mode] [-a addr_mode] [-p ports] [-A] [-W] <IP|CIDR> [IP|CIDR ...]
```

* **`-c <num>`**: DOWN判定の閾値（デフォルト: `5`）。連続失敗回数がこの値を**超えた**場合（デフォルトは `6` 回目以降）に `DOWN` と判定する。
* **`-w <sec>`**: WARNING発生回数を集計する直近時間窓（デフォルト: `600` 秒）。
* **`-m <mode>`**: セル表示モード（デフォルト: `rtt`）。
  * `rtt`: アドレス（太字）・直近RTTまたは検出手段・直近WARNING数（最大99）を表示。
  * `avg`: アドレス（太字）・過去100発の平均RTT・直近WARNING数を表示。
  * `compact`: アドレス（太字）と状態/WARNING数のみの高密度表示。
* **`-a <addr_mode>`**: アドレス表記とグルーピングモード（デフォルト: `auto`）。
  * `auto`: ターミナルの画面サイズ（行数・列数）に応じて `full` / `oct1` / `oct2` をリアルタイムに自動切替。
  * `full`: IP Address をフル表示（見出し行なし）。
  * `oct1`: `/24〜/32` 単位（`/23` 以下は `/24` 分割）でグループ化し、末尾 1 octet のみ表示。
  * `oct2`: `/16〜/24` 単位でグループ化し、末尾 2 octet をドット位置揃えで表示。
* **`-p <ports>`**: Step 2 で確認する TCP ポートをカンマ区切りで指定（デフォルト: `22,80,443,3389`）。
* **`-A`**: Step 2 の ARP Cache 検出を無効化。
* **`-W`**: Step 3 の NetBIOS / SMB 試験を無効化。
* **`-h`, `--help`**: ヘルプを表示して終了。

---

## 4. 状態遷移・OS判別・直近WARNING集計

```mermaid
stateDiagram-v2
    [*] --> INIT
    INIT --> OK : 応答あり (ICMP / ARP / TCP / NBNS / SMB)
    INIT --> WARN : 全方式で未応答 (fail = 1)

    OK --> OK : 応答あり (fail = 0)
    OK --> WARN : 確定メソッドで未応答 (fail = 1)

    WARN --> OK : 応答あり (fail = 0)
    WARN --> WARN : 未応答 (1 <= fail <= threshold)
    WARN --> DOWN : 未応答 (fail > threshold)

    DOWN --> DOWN : 60秒未満は検査スキップ
    DOWN --> OK : 60秒周期フル検査で応答あり (fail = 0)
    DOWN --> DOWN : 60秒周期フル検査で未応答 (fail++)
```

### 状態・OS別カラーリング
| 状態 / OS判定 | 表示色 | 条件 |
| :--- | :--- | :--- |
| **INIT (`scan..`)** | Purple (Magenta) | 初回起動時のスキャン完了待ち状態 |
| **OK (ping / UNIX / 他)** | 緑 (Green) | `ICMP` / `TCP` 等で生存確認済み、かつ Windows 以外（TTL $\le$ 64、TCP 22 等） |
| **OK (Windows推定)** | 水色 (Cyan) | 生存確認済み、かつ以下のいずれかに該当：<br>・ICMP の TTL が `65 〜 128`（初期TTL=128）<br>・NetBIOS (UDP 137) に応答<br>・Windows固有ポート（TCP `135, 3389, 5985, 5986`）に応答 |
| **OK (ARP / SMB検出)** | デフォルト前景色 | `ARP` キャッシュまたは `SMB` (`445/139`) で生存確認済み（アドレス部のみ太字） |
| **WARN** | 黄色 (Yellow) | 連続失敗カウントが `1` 〜 `threshold` 以下（発生時刻をタイムスタンプキューに記録） |
| **DOWN** | 赤 (Red) | 連続失敗カウントが `threshold` を超えた（デフォルト `6` 以上）。確定後は60秒間隔で再検査 |

### 直近WARNING集計（$O(1)$ リングキュー）
* ホストごとに `WARN` 発生時の `os.time()` をキューに記録し、毎サイクル `現在時刻 - warn_window_sec`（デフォルト600秒）より古いエントリを先頭から破棄する。
* 画面上の各ホストセルには最大 `99`（`W:99`）まで表示し、ヘッダーには全ホストの合計値を表示する。

---

## 5. ホストデータ構造とRTT統計

```mermaid
classDiagram
    class Host {
        +int ip_int
        +string ip
        +int oct3
        +int oct4
        +string state "INIT | OK | WARN | DOWN"
        +string method "ICMP | ARP | TCP | NBNS | SMB | nil"
        +int port
        +string preferred_method
        +int preferred_port
        +bool ever_seen
        +string os_type "win | unix | net | nil"
        +bool os_checked
        +int fail_count
        +int[] warn_ts
        +int warn_recent "0..99"
        +int last_down_check
        +float last_rtt
        +float[] rtts "最大100件のリングバッファ"
        +record_rtt(rtt)
        +calc_stats() Stats
    }
    class Stats {
        +float min
        +float max
        +float avg
        +float stddev
        +int count
    }
    Host --> Stats : calculates
```

---

## 6. ターミナル表示仕様（UI）

カーソルホーム移動（`\27[H`）と行末クリア（`\27[K`）によるちらつき防止描画を行い、スキャン中はヘッダー右端に現在実行中のステップ（`Step 1: ICMP...` 等）をリアルタイム表示する。

### 画面サイズ連動レイアウト（`auto` 判定ルール）
1. **`full`（フルIP表示）:** 全ホストがフルIP表記で1画面に収まる場合に選択。グループ見出し行なしでIP昇順に左端から並べる。
2. **`oct1`（末尾 1 octet 表示: `/24〜/32` 単位）:** フルIPで1画面に収まらない場合に選択。ブロックごとに色分けされた見出し行（`[172.16.6.0/24] (254|OK:250 ...)`）の後ろの空きスペースから列境界（`cell_width` 倍数）に揃えてホストを配置し、2行目以降は行頭インデントなしでフル幅表示する。
3. **`oct2`（末尾 2 octet 表示: `/16〜/24` 単位）:** `oct1` では1画面に収まらず、かつ `/16〜/24` 統合のほうが必要行数が少なくなる場合に自動選択。第3・第4オクテットをドット位置揃え（`  6.1  `）で表示する。

### セル表示フォーマット（`rtt` モード時）
アドレス部分（太字）＋ スペース2つ ＋ 結果（7文字左詰め）＋ 直近WARN数（5文字）で構成し、同一行内のセル同士を `,` で区切る。

* **初回スキャン中（INIT）:** `  2  scan..     ` （Purple）
* **正常（ICMP）:** `  2  4.33ms     ` （緑または水色）
* **正常（ARP / SMB）:** `  3  ARP        ` / `  6  S:1.10ms   ` （デフォルト前景色）
* **正常（TCP / NBNS）:** `  4  T:1.25ms   ` / `  5  N:0.80ms   ` （緑または水色）
* **正常（過去600秒内にWARN歴あり）:** ` 10  0.85ms W:2 `
* **警告（WARN）:** ` 11  3/5    W:3 ` （黄）
* **ダウン（DOWN）:** `  1  DN(8)  W:5 ` （赤）

---

## 7. 将来拡張予定

* **状態変化ログ（TSV形式）:** `-l <file>` オプションを追加し、`on_state_change()` フックから `Timestamp \t IP \t OS \t Method \t OldState \t NewState \t FailCount \t AvgRTT` を出力。
* **RTT遅延警告:** `calc_stats()` の `avg` / `stddev` を利用し、応答時間が異常に遅延しているホストを黄色等で警告表示。
* **IPv6対応:** CIDR展開部およびバックエンド実行部（`ping6` / `fping6` / IPv6ソケット）の拡張。