# scripts

pipeline の周辺で使う、検証・運用向けの補助スクリプトを置くディレクトリです。

Agurim fork のビルド、保存 run のダッシュボード出力、capture window の抽出、
CAIDA などの MPLS ラベル除去（`decap_mpls.py`、[取り込みガイド](../docs/guide/caida-ingest.md)）に使います。

使用時の前提は [実データ実行 runbook](../docs/guide/real-data-execution-runbook.md)、
全体の入口は [ルート README](../README.md) を参照してください。
