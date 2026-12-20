# MAWI Global Analysis

バックボーンのパケットキャプチャを対象に、フロー、プレフィックス、および
scan-like な観測パターンを再現可能に分析するためのリポジトリです。
Prefix 選定器の入力は IPv4 TCP/UDP に限定します。

## 処理の流れ

```text
raw packet captures
  -> 再利用可能な flow / Aguri cache
  -> 実験ごとの結果と provenance
  -> 集計 CLI による論文用の図・ダッシュボード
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
| [docs/](docs/) | 運用・設計・AI 向けドキュメント。 |
| `results/` | 実験固有の artifact と manifest。 |
| [scripts/](scripts/README.md) | 検証・運用向けの補助スクリプト。 |
| [src/](src/README.md) | 解析パイプラインの Python パッケージ。 |
| [tests/](tests/README.md) | unit、integration、fixture。 |
| [vendor/](vendor/README.md) | リポジトリに同梱する外部ソース。 |

## 実験と解析

利用する実験条件は [configs/](configs/README.md) から選びます。実行済みの結果は
`results/` の run manifest とともに確認し、各集計 CLI（フローサイズKS・通信構成など）で
集計・可視化します。実行コマンドと raw data の扱いは、先に
[実データ実行 runbook](docs/guide/real-data-execution-runbook.md) を確認してください。

AI エージェント向けの参照順と研究契約は [docs/agent/](docs/agent/README.md) にあります。

## Prefix 選定経路

| 経路 | 選定器への入力 | 実行・比較 |
| --- | --- | --- |
| PCAP BPF | Aguri3 が `-f 'ip and (tcp or udp)'` で捕捉パケットを選別 | [Pipeline と scan を含む実行手順](docs/guide/real-data-execution-runbook.md) |
| 直接 Prime | IPv4 TCP/UDP の双方向 canonical flow から変換した record | [選定](docs/guide/agurim-prime.md)・[packet／byte／flow 比較](docs/guide/rls-weight-comparison-dashboard.md) |
| Two-stage | 同じ canonical record を Aguri3 に渡し、残余カウンタを Agurim に引き継ぐ | [選定・packet／byte／flow 比較](docs/guide/aguri-two-stage.md) |
| フロー数・パケット数・バイト数上位 /24 | 保存済み canonical IPv4 TCP/UDP の両端点で観測した全 /24 | [MAWI・CAIDA共通の選定・5方式比較手順](docs/guide/ranked-prefix-selection.md) |

各経路は `prefixes.csv`、`flow_prefix_membership.csv`、`run_manifest.json` を出力します。
選定済み台帳を使う別リポジトリの全 IPv4 プロトコル集計については
[研究契約](docs/agent/research-contract.md#artifact-boundaries-and-reproducibility)を参照してください。

### フロー数・パケット数・バイト数上位 /24

観測した全 /24 をフロー数、パケット数、元フレームの総バイト数の降順で独立に順位付けし、各30件を選定します。
同値はネットワークアドレスの数値昇順で決めます。方式間でPrefixや所属フローが重複し得ます。

```bash
# DATASET はローカルID、FLOWS は保存済み canonical flows.csv のパス
uv run python -m mawi_global_analysis.ranked_prefix_selection run \
  --root "$PWD" --dataset "$DATASET" --flows "$FLOWS" --mode all
```

既存の flow・packet に追加する場合は `--mode byte`、従来の2方式のみなら `--mode both` を使います。

## フローサイズ分布とKS値

baseline runの各native PrefixとOverall IPv4のフローサイズ分布を比較し、KS値つきの論文用の図
（4種類の並び順）と切り替え用ダッシュボードを作れます。
上位 /24 の選定は `aggregate --selection-run top24-flow-n30`、
`--selection-run top24-packet-n30`、`--selection-run top24-byte-n30` で接続できます。
[フローサイズKSガイド](docs/guide/flow-size-ks.md)を参照してください。

## Prefixごとの通信構成

KS値と同じフロー・所属で、各PrefixとOverallの（プロトコル, サービスポート）ごとのフロー数・
パケット数・バイト数と割合を集計できます。[通信構成ガイド](docs/guide/port-composition.md)を参照してください。
現行の12通信クラスでは、HTTP/3 を考慮して UDP/443 を web に含めます。
保存済みの4方式に `--with-byte` でバイト数上位を追加する[Web12再解析](docs/guide/traffic-class.md#web12)を実行できます。
通信クラスに分類した結果から、ヒートマップ・100%積み上げ横棒・散布図ダッシュボードを
作れます。[通信クラスガイド](docs/guide/traffic-class.md)を参照してください。

## プレフィックス分布ダッシュボード

保存済みflow-lengthキャッシュから、オフラインで閲覧できる単体HTMLを生成できます。
生成・Macへのコピー・メモの書式は[ダッシュボードガイド](docs/guide/prefix-dashboard.md)を参照してください。
