# `pingmon` 仕様書

イベント運用時などに、提供サーバーやネットワーク機器（10台〜1000台規模）のICMP疎通をリアルタイム監視するための軽量CLIツール。

## 1. 動作環境・前提

| 項目 | 仕様 |
| :--- | :--- |
| **対応OS** | FreeBSD（主対象）, Linux (Debian/Ubuntu), macOS |
| **実行環境** | Lua 5.1 〜 5.4（標準ライブラリのみ使用 / LuaRocks 不使用） |
| **プロトコル** | IPv4（IPv6は将来拡張） |
| **バックエンド** | `fping` 優先 / 未導入時は OS標準 `ping` へ自動フォールバック |

## 2. システムアーキテクチャ

Luaのコルーチンを用いた3段パイプライン（プロデューサー／コンシューマー型）で、1秒サイクルの監視・解析・描画を制御する。

```mermaid
flowchart LR
    subgraph Main["Main Dispatcher (1秒サイクル)"]
        direction LR
        M["Monitor Coroutine<br/>(ICMP実行・結果回収)"]
        A["Analyzer Coroutine<br/>(状態遷移・RTT統計更新)"]
        R["Renderer Coroutine<br/>(MultiColumn描画)"]
    end

    CLI["CLI引数<br/>(IP / CIDR / -c / -m)"] --> Expand["CIDR展開・重複除去<br/>IP数値昇順ソート"]
    Expand --> Main

    M -->|"(results, elapsed)"| A
    A -->|"(counts, elapsed)"| R
    R -->|"yield"| M

    M -.->|"fpingあり"| FP["fping<br/>(単一プロセス並列)"]
    M -.->|"fpingなし"| SP["OS標準 ping<br/>(100並列バッチ / パイプ回収)"]
    A -.->|"状態変化時フック"| Hook["on_state_change()<br/>(将来: TSVログ出力)"]
```

### バックエンド自動切替仕様

起動時に `uname -s` および `command -v fping` で環境を自動判定する。

* **`fping` 検出時:** `fping -e -r 0 -t 1000` を単一プロセスで実行し、全ホストの応答とRTTを回収する。
* **標準 `ping` フォールバック時:** 一時ファイルを作成せず、`io.popen` とシェルのバックグラウンド実行（100台単位のバッチ並列 + `wait`）で結果を回収する。
  * Linux: `ping -c 1 -W 1 <IP>`
  * FreeBSD / macOS: `ping -c 1 -W 1000 <IP>`

## 3. コマンドライン引数とターゲット展開

設定ファイルは使用せず、すべてコマンドライン引数で指定する。

```sh
lua pingmon.lua [-c threshold] [-m mode] <IP|CIDR> [IP|CIDR ...]
```

* **`-c <num>`**: DOWN判定の閾値（デフォルト: `5`）。連続失敗回数がこの値を**超えた**場合（デフォルトは `6` 回目以降）に `DOWN` と判定する。
* **`-m <mode>`**: セル表示モードの切り替え（デフォルト: `rtt`）。
  * `rtt`: 直近のRTT（ms）を表示する。
  * `avg`: 過去100発の平均RTT（ms）を表示する。
  * `compact`: IPアドレスのみの高密度表示を行う。
* **`-h`, `--help`**: ヘルプを表示して終了。
* **CIDR展開ルール:**
  * Lua 5.1〜5.4 互換のため、ビット演算子を使わず純粋な算術演算で展開する。
  * ネットワークアドレス（先頭）とブロードキャストアドレス（末尾）は除外する（`/32` は単一IP、`/31` は両端を含める）。
  * 複数指定されたブロックの重複IPをマージし、**IPアドレスの数値昇順**でソートする。

## 4. 監視パラメータと状態遷移

* **送出間隔:** `1` 秒固定（処理時間が1秒未満なら残り時間を `sleep`、1秒超過時は即座に次サイクル開始）
* **タイムアウト:** `1` 秒固定

```mermaid
stateDiagram-v2
    [*] --> INIT
    INIT --> OK : 応答あり (fail = 0)
    INIT --> WARN : タイムアウト (fail = 1)

    OK --> OK : 応答あり (fail = 0)
    OK --> WARN : タイムアウト (fail = 1)

    WARN --> OK : 応答あり (fail = 0)
    WARN --> WARN : タイムアウト (1 <= fail <= threshold)
    WARN --> DOWN : タイムアウト (fail > threshold)

    DOWN --> OK : 応答あり (fail = 0)
    DOWN --> DOWN : タイムアウト (fail++)
```

| 状態 | 表示色 | 条件 |
| :--- | :--- | :--- |
| **OK** | 緑 | 直近のICMP応答あり（連続失敗カウントを `0` にリセット） |
| **WARN** | 黄 | 連続失敗カウントが `1` 〜 `threshold` 以下 |
| **DOWN** | 赤 | 連続失敗カウントが `threshold` を超えた（デフォルト `6` 以上） |

## 5. ホストデータ構造とRTT統計

各ホストは過去 **100発分** のRTT（ms）をリングバッファで保持し、`calc_stats(host)` によりいつでも統計値を算出できる。

```mermaid
classDiagram
    class Host {
        +int ip_int
        +string ip
        +string state "INIT | OK | WARN | DOWN"
        +int fail_count
        +float last_rtt
        +float[] rtts "最大100件のリングバッファ"
        +int rtt_idx
        +int rtt_count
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

## 6. ターミナル表示仕様（UI）

画面全体のクリアによるちらつきを防ぐため、カーソルホーム移動（`\27[H`）と行末クリア（`\27[K`）を用いた固定ダッシュボード形式で描画する。

### レイアウト構成

1. **ヘッダー（2行固定）:**
   * ツール名、使用バックエンド、表示モード（`rtt` / `avg` / `compact`）、稼働スピナー（`| / - \`）、サイクル回数（`#N`）、現在時刻、総台数、状態別サマリー（`OK / WARN / DOWN`）、閾値、サイクル所要時間。
2. **ホスト一覧（MultiColumn）:**
   * 起動時に監視対象IPの最大文字数（`max_ip_len`）を計算し、選択された表示モードに応じて1セルの幅を動的に決定する（`compact`: `max_ip_len + 8`、`rtt`/`avg`: `max_ip_len + 13`）。
   * `stty size` で取得したターミナル幅とセル幅から列数を自動計算し、**IPアドレス昇順**（左から右へ横方向流し込み）で配置する。
   * **モード別セル表示フォーマット:**

| モード | OK（緑） | WARN（黄） | DOWN（赤） |
| :--- | :--- | :--- | :--- |
| **`rtt`** *(デフォルト)* | `● 192.168.1.254   0.42ms` | `▲ 192.168.1.254      3/5` | `✖ 192.168.1.254    DN(6)` |
| **`avg`** | `● 192.168.1.254  ~0.51ms` | `▲ 192.168.1.254      3/5` | `✖ 192.168.1.254    DN(6)` |
| **`compact`** | `● 192.168.1.254` | `▲ 192.168.1.254(3)` | `✖ 192.168.1.254(6)` |

3. **フッター（画面外アラート / 方式A）:**
   * 監視台数が1画面の表示上限を超えた場合、画面外に存在する `DOWN` / `WARN` ホストのIPと失敗回数をフッターに集約表示して見逃しを防ぐ。
   * 画面外がすべて `OK` の場合は `... N more hosts hidden (all OK)` を表示する。

## 7. 将来拡張予定

* **状態変化ログ（TSV形式）:** `-l <file>` オプションを追加し、`on_state_change()` フックから `Timestamp \t IP \t OldState \t NewState \t FailCount \t AvgRTT` を出力。
* **RTT遅延警告:** `calc_stats()` の `avg` / `stddev` や閾値オプションを利用し、応答時間が異常に遅延しているホストを黄色等で警告表示。
* **IPv6対応:** CIDR展開部およびバックエンド実行部（`ping6` / `fping6`）の拡張。