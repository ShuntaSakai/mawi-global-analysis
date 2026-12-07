# 観測済み Random /24 Prefix 選定

卒論では通信量基準（Aguri3・Agurim）、フロー数基準（Canonical Two-stage Aguri）、
Random /24 の各選定について、Overallとのフローサイズ分布の乖離を比較する。
Random /24 はデータセットごとに、観測した /24 から30件を非復元抽出する比較群である。
MAWI・CAIDAで同じ選定器と設定を使う。

## 母集団とフロー所属

- 保存済みcanonical CSVのIPv4 TCP/UDPフローから、`src_ip` と `dst_ip` の両方を含む
  親 /24 を求め、重複を取り除く。実際に観測した全 /24 を候補とする。
- 各 /24 を等しく扱う。フロー数・パケット数・バイト数などによる重み付けや
  最低条件を設けない。観測フローが1件の /24 も候補とする。
- 他の選定runは参照しない。他の方式とPrefixや所属フローが重複しても再抽出しない。
- 双方向5タプルのフローを src OR dst で所属させる。両端が同じ /24 なら当該スコープで
  1フロー、異なる選定 /24 に入るなら各 /24 で1フローと数える。
  `native` と `normalized_24` の両方に所属辺を記録する。Scan-likeフローの除外は行わない。
- 方式によって選定件数、native Prefixの長さ、Prefixごとのフロー数が異なり得る。
  観測フロー数が極端に少ないPrefixのKS値は、サンプル数と併せて解釈する。

## 抽出と再現性

SHA-256の順位付け（`mawi-random24-sha256-v1`、version 1）を使う。
固定Seed `20260408` は順位付けのパラメータで、データセットの日時とは無関係。
候補ごとに、アルゴリズムIDのASCII、NUL、Seedの8バイト符号なしビッグエンディアン、
/24ネットワークアドレスの4バイトを連結してSHA-256を求める。
ダイジェストの昇順で上位30件を選び、同値ならネットワークアドレスの数値昇順で決める。
母集団が30件なら全件を選び、30件未満なら必要件数と観測件数を表示して停止する。

同一母集団ではCSV行順、チャンクサイズ、同じ /24 の観測頻度を変えても選定と順位は同じ。
membership CSVの行順は入力のフロー順に従う。集合ハッシュはASCII
`mawi-random24-set-v1` + NUL + 数値昇順の4バイトアドレス列から計算する。
選定ハッシュはASCII `mawi-random24-selection-v1` + NUL + 抽出順位順の4バイトアドレス列から計算する。

## MAWI・CAIDA共通の実行方法

リポジトリルートで、ローカルのデータセットIDと保存済みCSVの実パスを設定する。
KS値を集計する場合は、同じデータセットの `baseline` runが参照するCSVを `FLOWS` に指定する。
Random選定自体は `baseline` や他の選定runがなくても実行できる。

```bash
# MAWIの例
DATASET=202604081400
FLOWS=/path/to/mawi/canonical/flows.csv

# CAIDAで実行する場合はこちらの値を使う（IDは例）
# DATASET=caida-20240718-190000-dira
# FLOWS=/path/to/caida/canonical/flows.csv

RUN=random24-n30-s20260408
uv run python -m mawi_global_analysis.random_prefix_selection audit-inputs \
  --root "$PWD" --dataset "$DATASET" --flows "$FLOWS" --json

uv run python -m mawi_global_analysis.random_prefix_selection run \
  --root "$PWD" --dataset "$DATASET" --flows "$FLOWS" \
  --seed 20260408 --chunksize 100000 --run "$RUN"

uv run python -m mawi_global_analysis.random_prefix_selection verify \
  "results/$DATASET/$RUN/run_manifest.json" --json
```

`audit-inputs` は読み取り専用で、隣接する `flow_manifest.json` と
`flows-v4` のフロー生成設定、キャッシュ指紋、CSVのヘッダー・行数・SHA-256を確認する。
上流のmanifestに `flows_sha256` がある場合は照合する。現行フロー生成器のmanifestは
CSVハッシュやPCAPパスを保存しないため、その場合は実行時に計算したCSVのハッシュと、
manifestに記録された入力PCAPのSHA-256を来歴として固定する。PCAP本体は読み込まない。

`run` は双方向5タプルとflow IDの一意性を確認し、SQLiteとチャンク処理で集計する。
同じ5タプルを複数フローに分割するタイムアウト付きキャッシュは、この一意性条件を満たさない。
卒論比較には同一の観測区間から生成したno-timeoutのcanonical CSVを使う。
一時領域で成果物を生成・照合し、入力ファイルの改変が検出された場合は停止する。
既存runは上書きせず、成功manifestを最後に公開する。
`verify` は固定した入力ハッシュと実装ハッシュを確認し、抽出とmembershipを再構築して照合する。

## 成果物

すべて `results/<dataset>/<run>/` に保存する。

| ファイル | 内容 |
| --- | --- |
| `prefixes.csv` | 選定した30件のnative /24、順位、normalized /24、フロー数、パケット数、元Ethernetフレームのバイト数 |
| `flow_prefix_membership.csv` | native・normalized /24それぞれの所属辺、`src_match`・`dst_match` |
| `selection_population.csv` | 観測された全 /24 を数値昇順で記録。選定フラグと選定順位を含み、未選定行の順位は空欄 |
| `selection_config.yaml` | 母集団の定義、SHA-256の順位付け、30件、固定Seed、フロー所属方法 |
| `run_manifest.json` | `random-prefix-selection-run-v2`。データセットID、入力CSVとflow manifestのパス・ハッシュ、入力PCAPのSHA-256、フロー定義、母集団・選定結果・各成果物・実装のハッシュとGit commit |

旧条件の保存済み成果物は従来のrun名とschema v1で識別する。
現行の `verify` はschema v2を受け付ける。新しい実験には上記のrun名を使う。

## KS値集計・作図

```bash
KS_OUTPUT="results/$DATASET/flow-size-ks-$RUN"
uv run python -m mawi_global_analysis.flow_size_ks aggregate \
  --root "$PWD" --dataset "$DATASET" --run baseline \
  --selection-run "$RUN" --output "$KS_OUTPUT"
uv run python -m mawi_global_analysis.flow_size_ks render --input "$KS_OUTPUT"
```

Overallは同じデータセットの `baseline` runの全canonical IPv4 TCP/UDPフローとする。
集計・作図の詳細は[フローサイズKSガイド](flow-size-ks.md)を参照。

## プロトコル構成集計への引き渡し

`mawi-protocol-analysis` には選定runの `prefixes.csv` と `run_manifest.json` を渡し、
`--expected-prefix-count 30` を明示する。連携先は元のPCAP（またはgzip展開後）の
ハッシュを入力来歴と照合し、台帳のnative /24で全IPv4プロトコルを集計する。
連携先の現行CLIはMAWIの対象観測窓に固定されているため、CAIDAでのプロトコル構成集計には
連携先での観測窓の対応が別途必要となる。

合成データでRandom30、KSの30件集計・作図、MAWI観測窓の合成PCAPを用いた
連携先CLIを検証した。MAWI・CAIDAの実キャプチャを使ったRandom30の選定結果と
実行時間・ディスク使用量は別途検証する。
