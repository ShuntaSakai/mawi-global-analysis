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

## 15 分の本番実行（2026-12-10〜13、2 台目）

`caida-20240718-1900-15m`（mpls-decap-v2）で、3 つの選定と下流の解析をすべて行った。

### 結果の規模

| 項目 | 値 |
| --- | --- |
| canonical フロー（`flows.csv`） | 144,687,991 |
| Overall（IPv4 TCP/UDP） | 134,853,081 |
| 読み飛ばし `capture_truncated_undecodable` | 104,696,491 パケット（TCP/UDP 以外と 2 つ目以降のフラグメント） |
| 選定された native Prefix | 通信量基準（Aguri3）25、2 段階 Aguri（flow）9、Random 30 |
| 2 段階 Aguri のバイト数の頭打ち | 19 フロー、切り捨て 74,941,602,809 B（下記） |

### 所要時間とメモリ（実測）

| 工程 | 所要時間 | 最大メモリ | 備考 |
| --- | --- | --- | --- |
| MPLS 除去（全体） | 4 時間 35 分 | 62 MB | 見積もり 2.5 時間の約 2 倍 |
| パイプライン 1 回目：入力ハッシュ＋フロー生成（256 区画・96 ワーカー） | 6 時間 54 分 | 最大 1 プロセス 766 MB | Aguri3 の段階で `/tmp` が溢れて失敗するまでの時間を含む |
| パイプライン 2 回目：Aguri3〜membership（`--force aguri`） | 5 時間 35 分 | 5.8 GiB | 大半は Aguri3（標準入力で読む）。最大メモリは scan-stats |
| 2 段階 Aguri（flow） | 3 時間 37 分 | 870 MB | |
| Random（n=30） | 9 時間 24 分 | 591 MB | 検証のための 2 回目の生成を含む |
| KS（1 本） | 19〜21 分 | 0.5〜1.4 GB | |
| 通信構成（1 本、3 本同時） | 26〜29 分 | 0.9〜1.6 GB | |
| 通信クラス `classify`・`render`、KS `render` | 数分 | 小 | |

ディスクの空きは最終的に 244 GiB（開始時 313 GiB、元の 160 GiB を削除済み）。
`flows.csv` は約 40 GiB、パイプライン run は 11 GiB。

### 本番で直した問題

- **Aguri3 の入力**：以前は gzip の入力を展開した pcap を `/tmp` に書き出してから Aguri3 に
  読ませていた。15 分は展開すると数百 GiB で、2 台目の `/tmp`（tmpfs）の容量を超えて失敗した。
  現在は展開したデータを `-r -` で Aguri3 の標準入力に流す（`aguri.py`）。キャッシュの識別は
  変わらない。1 分ぶんで、ファイル入力の既存キャッシュと `raw.agurim.txt`・`aguri_candidates.csv`
  がバイト単位で一致した（`raw.agr` は `%aggregated in … ms` の処理時間の行だけが毎回変わる）。
- **2 段階 Aguri のバイト数**：変換先の `aguri_flow` はパケット数とバイト数が 32 ビット。
  15 分には 4 GiB を超えるフロー（最大 17,367,162,182 B）が 19 本あり、変換で停止した。
  flow モードは 1 フロー 1 件で重み付けし、バイト数を使わないので、flow モードに限り
  `2^32−1` で頭打ちにして、本数と切り捨てた量を監査記録に残す（`saturated_byte_flows`、
  `saturated_frame_bytes_excess`）。選定と KS の表は変わらない（KS は `flows.csv` から計算する）。
  packet・byte モードは従来どおり停止する。詳細は [2 段階 Aguri](aguri-two-stage.md)。
- **日本語フォント**：2 台目には TeX Live も fontconfig も無い。原ノ味角ゴシック
  （`HaranoAjiGothic-Regular.otf`）を `~/fonts/` に置き、`render` に `--font-file` で渡した
  （CTAN の `fonts/haranoaji.zip` から取り出せる）。
- **実行中の `git pull`**：Random は終了時に実装識別（`aguri_two_stage/stage.py` を含む）が
  開始時と同じかを確かめる。Random の実行中にコードを更新する場合は、`git worktree` で別の作業
  ディレクトリを作り、そちらから他の処理を動かす（`--root` は元のリポジトリのまま）。
- **同じコマンドの二重実行**：出力先の有無は開始時に確かめ、最後に一時ディレクトリから名前を
  変える。同じ出力先へのコマンドを 2 つ同時に流すと、後から終わった方が `Directory not empty`
  で失敗する（先に終わった方の出力は完全。`summary.json` の `files` のハッシュで確認できる）。

### ディスクの計画（2 台目、空き 313 GiB で開始）

| ファイル | サイズ（GiB） | 根拠 |
| --- | --- | --- |
| 元の 15 分 | 160 | 実測 |
| MPLS 除去後の 15 分 | 約 185 | 1 分の除去後 12.3 GiB × 15（gzip の強さの差で元より大きい） |
| 区画の pcap ＋ 通し番号 | 約 130 ＋ 約 12.5 | 1 分を 256 区画に分けた実測 8.6 ＋ 0.8 GiB × 15.2 |
| `flows.csv` | 約 40 | 実測 |
| パイプライン run（membership など） | 11 | 実測 |
| 2 段階 Aguri（キャッシュ＋run） | 約 17（一時ファイルで実行中はさらに増える） | 1 分 705 MB ＋ 478 MB × 14.5 |

区画化の直後が最も空きが少ない（約 145 GiB の見込み）。集計を終えた区画のファイルはその場で消える。

### 15 分の手順（2 台目、各工程を tmux で）

```bash
cd ~/mawi-global-analysis
SRC=~/datasets/caida/15min/caida_20240718_1900_1915.pcap.gz
DECAP=~/datasets/caida/decap/caida_20240718_1900_1915.decap.pcap.gz
D=caida-20240718-1900-15m; R=results/$D
LOG=~/verify/caida-15m; mkdir -p $LOG
FONT=~/fonts/HaranoAjiGothic-Regular.otf

# 1. MPLS ラベルの除去（mpls-decap-v2、時間範囲の指定なし）
/usr/bin/time -v -o $LOG/decap.time.log uv run python scripts/decap_mpls.py --input $SRC --output $DECAP
python3 -m json.tool $DECAP.mpls_decap.json   # tool_version、original_length_policy、source_sha256、件数

# 2. 1 台目のコピーの sha256sum が source_sha256 と一致することを確かめてから元を削除
rm $SRC

# 3. パイプライン（フロー生成は分割処理、Aguri3 は標準入力、後段は分割読み込み）
/usr/bin/time -v -o $LOG/pipeline.time.log uv run python run_pipeline.py \
  --input $DECAP --dataset-id $D --config configs/baseline.yaml \
  --run-name agurim-ipv4-tcp-udp-v4 --flow-partitions 256 --flow-workers 96
FLOWS=$(ls $PWD/data/$D/processed/flows/tcp-udp-no-timeout-*/flows.csv)

# 4. 2 段階 Aguri（flow）と Random を別々の tmux ウィンドウで同時に
uv run python -m mawi_global_analysis.aguri_two_stage run --root "$PWD" --dataset $D --flows "$FLOWS" \
  --build-dir "$PWD/build/agurim-two-stage-linux-packed-v2" --mode flow --run canonical-2stage-flow-t1-h0
uv run python -m mawi_global_analysis.random_prefix_selection run --root "$PWD" --dataset $D \
  --flows "$FLOWS" --seed 20260408 --chunksize 100000 --run random24-n30-s20260408

# 5. KS（Overall と flows は常にパイプラインの run）と図
uv run python -m mawi_global_analysis.flow_size_ks aggregate --root "$PWD" --dataset $D \
  --run agurim-ipv4-tcp-udp-v4 --output $R/flow-size-ks-agurim-ipv4-tcp-udp-v4
for S in canonical-2stage-flow-t1-h0 random24-n30-s20260408; do
  uv run python -m mawi_global_analysis.flow_size_ks aggregate --root "$PWD" --dataset $D \
    --run agurim-ipv4-tcp-udp-v4 --selection-run $S --output $R/flow-size-ks-$S
done
SELS="agurim-ipv4-tcp-udp-v4 canonical-2stage-flow-t1-h0 random24-n30-s20260408"
for S in $SELS; do uv run python -m mawi_global_analysis.flow_size_ks render --input $R/flow-size-ks-$S --font-file "$FONT"; done

# 6. 通信構成（3 本同時。ブロックは 1 回だけ流す）
for pair in agurim-ipv4-tcp-udp-v4:volume canonical-2stage-flow-t1-h0:flow_count random24-n30-s20260408:random24; do
  S=${pair%%:*}; M=${pair##*:}
  uv run python -m mawi_global_analysis.port_composition aggregate --root "$PWD" --dataset $D \
    --ks-bundle $R/flow-size-ks-$S --selection-method $M --output $R/port-composition-$S > $LOG/port-$S.log 2>&1 &
done; wait

# 7. 通信クラス（IANA 登録簿は MAWI と同じ保存物を使う）
for S in $SELS; do
  uv run python -m mawi_global_analysis.traffic_class classify --composition $R/port-composition-$S \
    --ks-bundle $R/flow-size-ks-$S --rule configs/traffic-classes.yaml --output $R/traffic-class-$S-classes-v2
done
uv run python -m mawi_global_analysis.traffic_class render \
  $(for S in $SELS; do echo --input $R/traffic-class-$S-classes-v2; done) \
  $(for S in $SELS; do echo --composition $R/port-composition-$S; done) \
  --iana-registry data/iana/20261210T064122Z/service-names-port-numbers.csv --font-file "$FONT" \
  --output $R/traffic-class-figures-port-details-classes-v2

# 8. クラス別のフローサイズ（3 本同時）とレポート
for S in $SELS; do
  uv run python -m mawi_global_analysis.traffic_class_size aggregate --root "$PWD" --ks-bundle $R/flow-size-ks-$S \
    --composition $R/port-composition-$S --traffic-class $R/traffic-class-$S-classes-v2 \
    --output $R/traffic-class-size-$S > $LOG/size-$S.log 2>&1 &
done; wait
uv run python -m mawi_global_analysis.traffic_class_size render \
  $(for S in $SELS; do echo --input $R/traffic-class-size-$S; done) --traffic-class web --output $R/traffic-class-size-report
```

- 手順 3 の間は `free -g` と `df -h ~` を見る。ワーカー 1 つは約 1 GiB を使う見込みで、
  区画ごとのフロー数の偏りに備えて 96 にしている。
- 区画化の作業ディレクトリは既定でキャッシュの隣（`.partition-scratch-…`）にでき、終わると消える。
  `/tmp` は tmpfs なので `--flow-scratch` に指定しない。
- 手順 3 の後、`flow_manifest.json` の `skipped_packet_counts` と `flow_partition_run.json` を確認する。
- 論文用に Mac へ写すのは、KS 3 本（`figures/` を含む）、`traffic-class-figures-port-details-classes-v2`、
  `traffic-class-size-report`。MAWI と同じ構成。
