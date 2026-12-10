# CAIDA トレースの取り込み

MAWI と同じ選定・KS 解析を CAIDA のトレースへ適用する前処理と注意点。
観測値は 2026-12-08 に研究室PCで
`~/datasets/caida/15min/caida_20240718_1900_1915.pcap.gz`（160 GB、gzip）の
先頭 200 万パケットで確認したもの。

## トレースの性質（確認済み）

- 古典PCAP、リンク種別 Ethernet（1）、マイクロ秒。先頭時刻は 2024-07-18 19:00:00 UTC。
- ヘッダのみ（記録長 14〜118 B）。元の長さ（orig_len）は残っており、
  バイト数の定義（orig_len）は MAWI と同じに使える。
- 両方向が1ファイルに入っている（MAC の組が逆向きのパケットが約半々）。
- 約 59 Gbps、約 820 万パケット/秒。15 分で約 74 億パケット。
- **約 29% が MPLS**。中身は IPv4 約 19 万、IPv6 約 27 万、その他（擬似回線など）約 12 万。
  IPv4 TCP/UDP パケットの約 12% が MPLS の中にある。ラベルは最大 4 段以上。
- MAWI 202604081400 の先頭 200 万パケットには MPLS は無い。

## MPLS の扱い：前処理でラベルを外す

フロー生成（dpkt）は MPLS の中の IPv4（ヘッダ長 20 B のみ）を解析するが、
Aguri3 と BPF `ip and (tcp or udp)` は MPLS を見ない。両者の対象パケットを
そろえるため、パイプラインの前に `scripts/decap_mpls.py` でラベルを外す。
パイプライン・Aguri3・BPF・設定は変えないので、MAWI の設定ハッシュ
（`ba9e46…`）と MAWI のキャッシュはそのまま使える。

`mawi_global_analysis.mpls_decap`（`mpls-decap-v2`）の規則：

- EtherType 0x8847/0x8848 のフレームはラベルを bottom-of-stack まで読み、
  次の 4 bit が 4 なら 0x0800、6 なら 0x86DD に書き換えてラベルを除く。
  記録長（caplen）だけからラベル分（4 B × 段数）を引く。元の長さ（orig_len）は
  MPLS ラベル込みの観測時の値を維持し、フローおよび Aguri3 のバイト数に使う。
  出力は解析用の派生 PCAP であり、ラベル除去後の実際のフレーム長を表すものではない。
- 擬似回線（制御ワード・内側 Ethernet）やスタック途中で切れたフレーム、
  MPLS 以外のフレームは変更しない。タイムスタンプ・分解能・順序・元の長さは保つ。
- `--start`/`--end`（`[start, end)`）で同時に時間範囲を切り出せる。
  `--stop-at-end` は時刻順のトレースでのみ使い、そのときも入力全体のハッシュは取る。
- `<output>.mpls_decap.json` に入出力の SHA-256 と件数（IPv4/IPv6 へ変換、
  変更なし、ラベル段数別）と `original_length_policy` を書く。既存ファイルは上書きしない。
- v1 で生成した CAIDA の派生 PCAP は元の入力から v2 で再生成すること。
  v1 由来のフロー・選定・KS 結果は v2 と混用しない。入力ハッシュが変わるため、
  新しい PCAP に対するキャッシュの識別も変わる。元の CAIDA PCAP は変更しない。

既存の `scripts/extract_capture_window.py` は dpkt の writer で書き出すため、
**元の長さを記録長で上書きしてしまう**。ヘッダのみのトレースでは使わないこと。

```bash
uv run python scripts/decap_mpls.py \
  --input  ~/datasets/caida/15min/caida_20240718_1900_1915.pcap.gz \
  --output ~/datasets/caida/decap/caida_20240718_1900_1915.decap.pcap.gz
```

合成データで約 82 万パケット/秒（gzip 入出力）。15 分全体で約 2.5 時間の見込み。

## フロー生成側の修正

ヘッダのみのトレースでは、MPLS ラベルや擬似回線の途中で切れたフレームを
dpkt が解析できない。`flow.py` は記録長が元の長さより短いフレームに限り、
これを既存の `capture_truncated_undecodable` に数えて読み飛ばす
（切れていないフレームの解析失敗は従来どおり致命的）。サンプルでは 1.8%。

## フロー生成の分割処理と後段の分割読み込み（2026-12-09）

1 プロセスのフロー生成は全フローを最後まで保持するため（1 フロー約 1 KB）、
15 分（約 2.1 億フロー）は 1 台目（61 GiB）に収まらない。次の 2 つで対処した。

- **フロー生成の分割処理**（`flow_partition.py`、`ip-pair-crc32-v1`）：
  送信元・宛先 IP の組（向きは区別しない）の CRC32 でパケットを区画に分け、
  区画ごとに変更していない `flow.py` の集計を並列に動かす。元の通し番号で
  k-way 併合して `flow_id` を振り直すので、`flows.csv` と `flow_manifest.json` は
  1 プロセス版とバイト単位で同一になり、キャッシュの識別も変わらない。
  `run_pipeline.py --flow-partitions N --flow-workers W [--flow-scratch DIR]` で使う。
  作り方は `flow_partition_run.json` に記録する。集計を終えた区画の pcap と
  通し番号のファイルはその場で消す。timeout を使う設定では使えない。
- **後段の分割読み込み**（`streaming_stages.py`）：membership・scan-stats・
  scan-labels と保存済みラベルの検証は `flows.csv` を 100 万行ずつ読み、
  全体を読む実装とバイト単位で同一の CSV を書く。`membership.py`・
  `scan_windows.py`・`scan_labels.py` は変更していない（そのハッシュが
  2 段階 Aguri と Random の実装識別に入っているため）。
  `scripts/verify_streaming_stages.py` は既存 run の成果物を作り直して比べる。

### 実データでの検証（2026-12-09〜10）

| 検証 | データ | 結果 |
| --- | --- | --- |
| 分割版フロー生成 vs 1 プロセス版 | CAIDA 1 分（mpls-decap-v1、4.87 億パケット、14,509,218 フロー） | `flows.csv`・manifest のハッシュ一致。26 分 50 秒（1 プロセス版 3 時間 26 分）。64 区画・64 ワーカー、最大 1 プロセス 374 MB |
| 分割版フロー生成 vs 1 プロセス版 | MAWI 202604081400（35,866,348 フロー） | ハッシュ一致。14 分 25 秒。32 区画・16 ワーカー、最大 1 プロセス 1.27 GB |
| 後段：分割読み込み vs 全体を読む実装 | CAIDA 1 分 | 4 成果物一致。分割読み込み：membership 101 秒・scan-stats 45 秒・scan-labels 25 秒、最大 681 MB。全体を読む実装：871 秒、18.1 GB |
| 後段：分割読み込み vs 旧実装の run | MAWI `agurim-ipv4-tcp-udp-v4` | 4 成果物一致。membership 123 秒・scan-stats 89 秒・scan-labels 33 秒、最大 2.5 GB |

1 分の CAIDA は修正前の `mpls-decap-v1` で作ったもので、上の比較（同一性）には
影響しないが、その KS などの数値を v2 の結果と混用しないこと。

### 資源の実測（CAIDA 1 分、2 台目）と 15 分の見積もり

15 分は 1 分の約 15 倍（レコード 15.2 倍、フロー約 14.5 倍）として比例で見積もる。

| 工程 | 1 分の実測 | 15 分の見積もり | メモリ |
| --- | --- | --- | --- |
| MPLS 除去（全体） | — | 約 2.5 時間 | 小 |
| フロー生成（分割処理、256 区画） | 26 分 50 秒 | 5〜6 時間（分割 約 3.5 時間は 1 プロセス） | 1 ワーカー約 1 GiB（96 ワーカーで約 90 GiB） |
| Aguri3（パイプライン内） | 未計測（キャッシュ再利用） | 未計測 | 小 |
| membership・scan-stats・scan-labels | 約 3 分 | 約 45 分 | 数 GB 以内 |
| 2 段階 Aguri（flow） | 20 分 13 秒、877 MB | 5 時間以上 | 1 GB 未満 |
| Random（n=30） | 50 分 45 秒、635 MB | 12 時間以上 | 1 GB 未満 |
| KS（1 本） | 約 1 分 45 秒、最大 743 MB | 約 25 分 | 1 GB 未満 |

2 段階 Aguri と Random は SQLite の主キーで重複を検査する（1 行ずつ挿入、
キャッシュ 8 MB）ため、比例より遅くなり得る。Random は検証のため選定を 2 回作る。
2 つは互いに依存しないので同時に流す。

### ディスクの計画（2 台目、空き 313 GiB で開始）

| ファイル | サイズ（GiB） | 根拠 |
| --- | --- | --- |
| 元の 15 分 | 160 | 実測 |
| MPLS 除去後の 15 分 | 約 185 | 1 分の除去後 12.3 GiB × 15（gzip の強さの差で元より大きい） |
| 区画の pcap ＋ 通し番号 | 約 130 ＋ 約 12.5 | 1 分を 256 区画に分けた実測 8.6 ＋ 0.8 GiB × 15.2 |
| `flows.csv` | 約 41 | 1 分 2.8 GiB × 14.5 |
| パイプライン run（membership など） | 約 16 | 1 分 1.1 GiB × 14.5 |
| 2 段階 Aguri（キャッシュ＋run） | 約 17（一時ファイルで実行中はさらに増える） | 1 分 705 MB ＋ 478 MB × 14.5 |

空き容量の推移：MPLS 除去後 約 128 → 元を削除して 約 288 → 区画化の直後 約 145（最小）→
`flows.csv` 完成後 約 247 → 後段と 2 段階 Aguri・Random・KS の後 約 210。

### 15 分の本番手順（2 台目、各工程を tmux で）

```bash
cd ~/mawi-global-analysis           # 083d915 以降
SRC=~/datasets/caida/15min/caida_20240718_1900_1915.pcap.gz
DECAP=~/datasets/caida/decap/caida_20240718_1900_1915.decap.pcap.gz
DATASET=caida-20240718-1900-15m
LOG=~/verify/caida-15m; mkdir -p $LOG

# 1. MPLS ラベルの除去（mpls-decap-v2、時間範囲の指定なし）
/usr/bin/time -v -o $LOG/decap.time.log uv run python scripts/decap_mpls.py --input $SRC --output $DECAP
python3 -m json.tool $DECAP.mpls_decap.json   # mpls-decap-v2、入力 SHA-256、件数を確認

# 2. 1 台目のコピーの sha256sum が上の入力 SHA-256 と一致することを確かめてから元を削除
rm $SRC

# 3. パイプライン（フロー生成は分割処理、後段は分割読み込み）
/usr/bin/time -v -o $LOG/pipeline.time.log uv run python run_pipeline.py \
  --input $DECAP --dataset-id $DATASET --config configs/baseline.yaml \
  --run-name agurim-ipv4-tcp-udp-v4 --flow-partitions 256 --flow-workers 96
FLOWS=$(ls $PWD/data/$DATASET/processed/flows/tcp-udp-no-timeout-*/flows.csv)

# 4. 2 段階 Aguri（flow）と Random を別々の tmux ウィンドウで同時に
/usr/bin/time -v -o $LOG/two-stage-flow.time.log uv run python -m mawi_global_analysis.aguri_two_stage run \
  --root "$PWD" --dataset $DATASET --flows "$FLOWS" \
  --build-dir "$PWD/build/agurim-two-stage-linux-packed-v2" --mode flow --run canonical-2stage-flow-t1-h0
/usr/bin/time -v -o $LOG/random.time.log uv run python -m mawi_global_analysis.random_prefix_selection run \
  --root "$PWD" --dataset $DATASET --flows "$FLOWS" --seed 20260408 --chunksize 100000 \
  --run random24-n30-s20260408

# 5. KS（Overall と flows は常にパイプラインの run）
uv run python -m mawi_global_analysis.flow_size_ks aggregate --root "$PWD" --dataset $DATASET \
  --run agurim-ipv4-tcp-udp-v4 --output results/$DATASET/flow-size-ks-agurim-ipv4-tcp-udp-v4
for SEL in canonical-2stage-flow-t1-h0 random24-n30-s20260408; do
  uv run python -m mawi_global_analysis.flow_size_ks aggregate --root "$PWD" --dataset $DATASET \
    --run agurim-ipv4-tcp-udp-v4 --selection-run $SEL --output results/$DATASET/flow-size-ks-$SEL
done
```

- 手順 3 の間は `free -g` と `df -h ~` を見る。ワーカー 1 つは約 1 GiB を使う見込みで、
  区画ごとのフロー数の偏りに備えて 96 にしている（区画の集計は 96 で約 37 分、128 で約 25 分）。
- 区画化の作業ディレクトリは既定でキャッシュの隣（`.partition-scratch-…`）にでき、終わると消える。
  `/tmp` は tmpfs なので `--flow-scratch` に指定しない。
- 手順 3 の後、`flow_manifest.json` の `skipped_packet_counts` と `flow_partition_run.json` を確認する。
