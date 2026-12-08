# configs

名前付き実験の YAML 設定を置くディレクトリです。flow、prefix、scan、Aguri、analysis
の実行条件を 1 ファイルにまとめます。

ここには実験設定のみを置き、PCAP、生成結果、Notebook 固有の表示設定は置きません。

`baseline.yaml`、`threshold_exploration.yaml`、`scan_source_driven_removal.yaml` は
すべて Aguri3 の `options` に `["-f", "ip and (tcp or udp)"]` を指定します。
PCAP からの選定ではこのフィルタが必須です。

`port-composition.yaml` は実験設定ではなく、通信構成の集計でサービスポートを決める規則です
（[通信構成ガイド](../docs/guide/port-composition.md)）。
`traffic-classes.yaml` は通信クラスの対応表と判定の基準値です（[通信クラスガイド](../docs/guide/traffic-class.md)）。

実行方法と実データの注意点は [実データ実行 runbook](../docs/guide/real-data-execution-runbook.md)、
全体の入口は [ルート README](../README.md) を参照してください。
