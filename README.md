# MAWI Global Analysis

バックボーンのパケットキャプチャを対象に、フロー、プレフィックス、および
scan-like な観測パターンを再現可能に分析するためのリポジトリです。
Prefix 選定器の入力は IPv4 TCP/UDP に限定します。

## 処理の流れ

```text
raw packet captures
  -> 再利用可能な flow / Aguri cache
  -> 実験ごとの結果と provenance
  -> Notebook による集計・可視化
```

共有可能な PCAP 由来の観測結果は `data/` に、実験固有のラベル・プレフィックス
選択・manifest は `results/` に保存します。研究上の意味論や証拠の区別は、実装から
推測せず関連ドキュメントと設定を確認してください。

## セットアップ

Python 環境は `uv` で同期します。Aguri stage を実行する場合は、vendored Agurim の
実行ファイルも必要です。

```bash
git clone --recurse-submodules <repository-url> mawi-global-analysis
cd mawi-global-analysis
uv sync
make -C vendor/agurim/src
```

実データの事前確認、実行順序、ストレージ要件の注意点は
[実データ実行 runbook](docs/guide/real-data-execution-runbook.md) を参照してください。

## ディレクトリ案内

| ディレクトリ | 役割 |
| --- | --- |
| [configs/](configs/README.md) | 名前付き実験の YAML 設定。 |
| [data/](data/README.md) | raw capture と再利用可能な処理済み cache。データ本体は通常 Git 管理外。 |
| [datasets/](datasets/README.md) | batch 実行で使うデータセット一覧。 |
| [docs/](docs/) | 運用・設計・AI 向けドキュメント。 |
| [notebooks/](notebooks/README.md) | 結果の集計、検査、可視化。 |
| `results/` | 実験固有の artifact、manifest、batch 出力。 |
| [scripts/](scripts/README.md) | 検証・運用向けの補助スクリプト。 |
| [src/](src/README.md) | 解析パイプラインの Python パッケージ。 |
| [tests/](tests/README.md) | unit、integration、fixture。 |
| [vendor/](vendor/README.md) | リポジトリに同梱する外部ソース。 |

## 実験と解析

利用する実験条件は [configs/](configs/README.md) から選びます。実行済みの結果は
`results/` の run manifest とともに確認し、Notebook で集計・可視化
します。実行コマンドと raw data の扱いは、先に
[実データ実行 runbook](docs/guide/real-data-execution-runbook.md) を確認してください。

AI エージェント向けの参照順と研究契約は [docs/agent/](docs/agent/README.md) にあります。

## Prefix 選定経路

| 経路 | 選定器への入力 | 実行・比較 |
| --- | --- | --- |
| PCAP BPF | Aguri3 が `-f 'ip and (tcp or udp)'` で捕捉パケットを選別 | [Pipeline と scan を含む実行手順](docs/guide/real-data-execution-runbook.md) |
| 直接 Prime | IPv4 TCP/UDP の双方向 canonical flow から変換した record | [選定](docs/guide/agurim-prime.md)・[packet／byte／flow 比較](docs/guide/rls-weight-comparison-dashboard.md) |
| Two-stage | 同じ canonical record を Aguri3 に渡し、残余カウンタを Agurim に引き継ぐ | [選定・packet／byte／flow 比較](docs/guide/aguri-two-stage.md) |
| Random /24 | canonical IPv4 TCP/UDP の両端点で観測した全 /24 | [MAWI・CAIDA共通の選定・検証手順](docs/guide/random-prefix-selection.md) |

各経路は `prefixes.csv`、`flow_prefix_membership.csv`、`run_manifest.json` を出力します。
選定済み台帳を使う別リポジトリの全 IPv4 プロトコル集計については
[研究契約](docs/agent/research-contract.md#artifact-boundaries-and-reproducibility)を参照してください。

### Random /24

通信量基準・フロー数基準と比較するため、データセットごとに観測済みの全 /24 から
30件を非復元抽出します。他方式の選定結果や通信量は抽出に使いません。
1フローだけの /24 も候補となり、方式間でPrefixや所属フローが重複し得ます。
固定Seed `20260408` のSHA-256順位付けで、同じ母集団から同じ選定結果を再現できます。

```bash
# DATASET はローカルID、FLOWS は保存済み canonical flows.csv のパス
uv run python -m mawi_global_analysis.random_prefix_selection run \
  --root "$PWD" --dataset "$DATASET" --flows "$FLOWS" \
  --seed 20260408 --chunksize 100000 --run random24-n30-s20260408
```

## フローサイズ分布とKS値

baseline runの各native PrefixとOverall IPv4のフローサイズ分布を比較し、KS値つきの論文用の図
（4種類の並び順）と切り替え用ダッシュボードを作れます。
Random選定は `aggregate --selection-run random24-n30-s20260408` で接続できます。
[フローサイズKSガイド](docs/guide/flow-size-ks.md)を参照してください。

## Prefixごとの通信構成

KS値と同じフロー・所属で、各PrefixとOverallの（プロトコル, サービスポート）ごとのフロー数・
パケット数・バイト数と割合を集計できます。[通信構成ガイド](docs/guide/port-composition.md)を参照してください。
その結果を通信クラス（web・dns・vpn など）に分類し、ヒートマップ・100%積み上げ横棒・散布図ダッシュボードを
作れます。[通信クラスガイド](docs/guide/traffic-class.md)を参照してください。

## プレフィックス分布ダッシュボード

保存済みflow-lengthキャッシュから、オフラインで閲覧できる単体HTMLを生成できます。
生成・Macへのコピー・メモの書式は[ダッシュボードガイド](docs/guide/prefix-dashboard.md)を参照してください。
