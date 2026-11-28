# 選定nativeプレフィックスごとのフロー長ヒストグラム

入口は `notebooks/06_prefix_flow_length_histograms.ipynb`。
flow lengthはcanonicalな双方向5タプルあたりの`packet_count`であり、バイト数ではない。
Raw / Broad removed / Broad retainedを同じ区間で比較する。

## 保存済み run の入力

`D=202604081400` と `run=scan_source_driven_removal` は設定例です。
Prefix の選定集合と件数は入力 run の台帳から読みます。
以下のテンプレートに一致するファイルを勝手に選ぶのではなく、**run manifestの記録を優先**する。

| ファイル | 標準位置 | 処理に使用する列・フィールド |
| --- | --- | --- |
| `run_manifest.json` | `results/<D>/<run>/` | status=success、dataset_id、config.text/hash、input.sha256、artifacts各path/row_count、cache.flows |
| `flows.csv` | `data/<D>/processed/flows/tcp-udp-no-timeout-<fingerprint[:10]>/` | flow_id、ip_version、packet_count、src_ip、dst_ip、protocol、initial_syn_sender_ip、observed_tcp_pattern、packets_from_src、packets_from_dst |
| `flow_manifest.json` | 上のflowsと同じディレクトリ（run.cacheに参照があればその参照を使用） | input_sha256、fingerprint、schema_version、flow_config、row_count |
| `flow_labels.csv` | `results/<D>/<run>/` | flow_id、strict_scan_like、broad_scan_like、strict_removed、broad_removed |
| `prefixes.csv` | 同上 | prefix、selected_for_analysis |
| `flow_prefix_membership.csv` | 同上 | flow_id、analysis_scope、analysis_prefix、src_match、dst_match |

使用列だけをチャンクで読み込むが、各CSVには既存定数`FLOW_COLUMNS`、
`FLOW_LABEL_COLUMNS`、`CORRECTED_LEDGER_COLUMNS`、`MEMBERSHIP_COLUMNS`の全正規列が
存在する必要がある。列欠落・古い非互換スキーマは明示停止する。CSVの手作業変更で合わせない。
`row_count`のないmanifestも停止し、成功済みrunの記録を確認する。

Aguriのraw出力・候補CSV、source_scan_windows、source_scan_summary、PCAPは今回の描画には不要。
時間窓集計と送信元要約しか残っていない場合、個々のflow length分布は復元できない。

## 実行設定

既存環境はrepo rootで`uv sync`を済ませ、Python 3.12のカーネルを使用する。
PCAP解析・Aguriのビルドは不要。今回の変更で依存ライブラリは追加していない。

研究室PC上で環境変数を設定してJupyterを起動する例:

```bash
export MAWI_ANALYSIS_ROOT=/path/to/mawi-global-analysis
export MAWI_DATASET_ID=202604081400
export MAWI_RUN_NAME=scan_source_driven_removal
export MAWI_FLOW_LENGTH_SCRATCH_DIR=/path/to/existing/large/local/scratch
export MAWI_FLOW_LENGTH_CHUNK_SIZE=100000
uv run jupyter lab notebooks/06_prefix_flow_length_histograms.ipynb
```

`SCRATCH_DIR`の例は実在するディレクトリに置き換える。Notebookの最初の設定セルでも
同じパラメータを直接設定できる。コードをこのrepoから起動し、データrootは別指定できる。
絶対artifact pathはDATA_ROOT変更では付け替わらない。移動済みファイルを黙って拾わず停止する。

デモは`MAWI_FLOW_LENGTH_DEMO=1`か`DEMO=True`でのみ有効。隔離された一時rootに
少数の合成CSV/manifestを作り、同じ検査・集計経路を通す。パターンラベルは合成の既知ラベルであり、
Scan検出器自体やMAWIデータの検証にはならない。入力欠落時の自動フォールバックはない。

Notebookは共通ビンの比較グラフとRawの一覧を表示する。Raw一覧の対象が
既定の4行×5列を超える場合は、表示セルの `NROWS`・`NCOLS` を増やす。
オフライン表示用HTMLは[ダッシュボードガイド](prefix-dashboard.md)のCLIから生成する。

## 集計と検査

- flows/labelsの全IDをディスク上で照合する。ファイル順序に依存せず、チャンク境界を跨ぐ
  重複ID、ラベル欠落、余計なラベル、孤立所属を拒否する。
- Strict⊆Broad、scan_likeとremovedの一致、除外対象の許可パターン・TCP・観測SYN送信元の存在を検査する。
  送信元を選んだ窓閾値の判定そのものは再実行しない。設定を照合した既存ラベルを使用する。
- 所属の(scope,prefix,flow_id)は一意。端点とsrc_match/dst_matchを照合し、全フローから
  計算したnative/normalized各範囲の期待所属数と比較して欠落も拒否する。
- native個別では1フローが2prefixに現れる場合がある。同一prefixに両端が入っても1回だけ。
  `selected_union`はflow_idの和集合で1回だけ。`overall_ipv4`は全IPv4フロー。
- Raw=removed+retained。除外率はremoved/Raw。各群の1パケット率と図の構成比は各群のNが分母。
- ビンは`[1,2),[2,3),[3,4),[4,8),[8,16),...`。全図共通の上端を最大値まで延長する。
  等幅カテゴリ表示の度数・構成比であり、確率密度ではない。
- 中央値/p95は整数packet_count別の正確な度数から線形補間する。ヒストグラム区間による近似や
  サンプリングはしない。空群はNaN、フローが0件の選定先も消さない。
- 初回集計は `unique_endpoint_ips`（対象範囲内src/dstのdistinct IPv4数）と
  `unique_sender_ips`（その端点方向のパケットを観測したdistinct IPv4数）も保存する。
  方向別カウンターを検証し、外部通信相手をprefix内IPへ混入させない。
  union・全IPv4も元の端点集合から集計し、群別・prefix別のdistinct数を加算しない。
  0件群は両値0。定義は `ipv4-prefix-endpoints-observed-senders-v1` として記録する。

RAMはチャンクサイズ、パース中の列、SQLiteの32MiBキャッシュ等に依存する。
一時SQLiteには全flow IDと必要観測・ラベル・所属を保持するため、ディスクはデータ量に比例する。
3,330万フローでは数GB以上の余裕が必要になる。実データの所要時間・最大使用量は未計測。
SQLiteのsort/group-byはOSの一時ディスクも使うので、その空き容量も確認する。
IP数の初回計算は一対象ずつSQLiteでdistinctを取り、全IP集合をPythonのRAMへ展開しない。
`overall_ipv4` の一時表は観測IP数に応じて増え、sort/group-byにも追加のディスクを使う。
正常終了・例外終了で作業用DBを削除する（強制終了時には残る可能性がある）。

IP数を含む統計は `flow-length-exact-v2` キャッシュの既存summary表に保存する。
キャッシュ識別情報にはIP数の定義IDを含める。`analyze_run()` の明示実行時に、v2がなければ
保存CSVを一度追加集計し、旧v1とは別フォルダーへ保存する。v1は変更・削除しない。
読み取り専用のHTML生成・個別図生成はv1も読めるが、存在しないIP数を0や推定値にしない。
通常のHTML生成はv2のIP数を自動で埋め込み、追加のhost-summary CSVを必要としない。

manifestにCSV内容SHA-256があれば検査する。古いrunには通常それがないため、設定hash、
cache fingerprint、schema、行数、IDと所属整合性の検査だけで過去のバイト単位同一性は証明できない。
記録済みproducerのflow fingerprint、flow cache manifestのパス/hash、membershipが参照する
prefix CSVのhashがあれば、その矛盾も拒否する。producer記録自体のない古いrunは許容する。
同一ID・行数を保った意味的な値の置換をすべて検出できるとは主張しない。
実データを用いた件数・図の再現は研究室PCで別途確認する。

## 検証方法

```bash
uv run pytest -q tests/unit/test_flow_length.py
uv run pytest -q
```

新規テストは既知の合成CSVを独立に作成し、NumPyの中央値・p95と比較する。
チャンクサイズ1/2/100、二重所属、0件prefix、空群、順序が逆のlabels、不正manifest/設定/値、
重複ID、孤立ID、所属欠落を検査する。デモモードの全コードセル実行と、実データ欠落時の停止も検査する。
集計に失敗した再実行では古い結果を無効化し、入力を変更したままの表示・保存も拒否する。
合成テストは実装検証であり、実データ再現の証拠ではない。

## 整数度数の保存と再利用

初回集計で `exact_counts.sqlite` に整数パケット数ごとの度数を保存する。
Notebookの既定キャッシュ先は
`<DATA_ROOT>/results/flow_length_exact_cache/<dataset>/<run>/`。
`MAWI_FLOW_LENGTH_EXACT_CACHE_DIR` で変更できる。

キャッシュはrun manifestとflow manifestの来歴、入力CSVのパス・サイズ・更新時刻を
照合する。SQLiteとsummary・histogramのチェックサムも検査する。入力が変わると
別の識別子で保存する。

プログラムから再利用するには `analyze_run(..., exact_cache_dir=Path(...))` を使う。
正確な整数度数から線形ヒストグラムを描くには
`flow_length_individual.plot_individual_target(result, target, x_max=100, y_axis="count")`
を使う。対象はnative CIDR、`selected_union`、`overall_ipv4`。
`x_max` を省略すると全域を表示する。割合の分母は表示範囲外を含む各群のフロー数。
