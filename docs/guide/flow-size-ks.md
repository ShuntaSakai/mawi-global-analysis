# フローサイズ分布とKS値（Overall vs native Prefix）

卒論の「乖離①」用の解析。Overallのフローサイズ分布が、通信主体を近似した各Prefixの
フローサイズ分布をどの程度代表しているかを、KS値（コルモゴロフ・スミルノフ統計量）で
定量化し、論文用の図とダッシュボードを作る。

## 研究上の定義

| 項目 | 定義 |
| --- | --- |
| 入力run | `run_pipeline.py` の corrected baseline run（Aguri3のデフォルト選定：packetとbyteのいずれかが閾値を超えたら候補）。BPF `ip and (tcp or udp)` |
| Prefix | `prefixes.csv` の `selected_for_analysis=True` の **native** CIDR（/24への正規化はしない） |
| フローサイズ | canonical双方向フローの `packet_count` |
| Overall | runの全canonical **IPv4** TCP/UDPフロー（IPv6は除外） |
| Prefixの所属 | `src_ip` または `dst_ip` がPrefixに含まれるIPv4フロー |
| KS値 D | `max_x |F_Overall(x) − F_Prefix(x)|`。整数度数から分数で厳密に計算する記述的な距離。p値は計算しない |
| x* | Dが最大になる最小のフローサイズ |

Prefixの所属は canonical の端点から再計算し、保存済み `flow_prefix_membership.csv` の
native辺とPrefixごとに件数と順序に依存しないflow_id指紋（ハッシュの和）が一致することを
確認する。一致しなければ停止する。KS値は別実装（numpy）でも計算し、差が 1e-12 を超えれば停止する。

## 実行

集計（研究室PCなど、runの保存先で実行）と作図は分かれている。作図は集計結果だけを読む。

```bash
# 1. 集計：新しいディレクトリに frequencies.csv / prefix_stats.csv / summary.json を出力
uv run python -m mawi_global_analysis.flow_size_ks aggregate \
  --root . --dataset 202604081400 --run <baseline run名> \
  --output results/202604081400/flow-size-ks-<baseline run名>

# 2. 作図：4種類の並び順 × PDF/PNG、dashboard.html を <input>/figures/ に出力
uv run python -m mawi_global_analysis.flow_size_ks render \
  --input results/202604081400/flow-size-ks-<baseline run名>
```

### 別のrunの選定を使う（フロー数基準・上位 /24）

`--selection-run <run名>` を付けると、選定Prefixだけをそのrun（2段階Aguri、上位 /24など）の
`prefixes.csv`（`selected_for_analysis`）から読み、Overallと全フローは `--run` のrunから読む。
4つの選び方で同じOverall・同じフロー定義を使えるので、Dを公平に比べられる。

- 選定runは `run_manifest.json` の `status=success`、`dataset_id` 一致、`artifacts.prefixes` /
  `artifacts.flow_prefix_membership` のpathとsha256の記録が必要。`prefixes.csv` は常にsha256を照合する。
- 上位 /24 は、選定とOverallのcanonical CSVと入力キャプチャのSHA-256が一致する場合に使える。
  既存のAguri選定では古いflowスキーマの台帳も利用できる。
- 所属は `--run` のフローから src OR dst で再計算し、Prefixごとのフロー数が選定runのnative辺の数と
  一致しなければ停止する（両キャッシュのフロー集合が違うことを意味する）。flow_idの一致は
  `summary.json` の `provenance.selection_run.membership_flow_ids_match` に記録し、
  上位 /24 の選定runでは不一致の場合に停止する。
- 選定runの名前・manifestとledgerのsha256・選定方法は `provenance.selection_run` に記録する。
- [上位 /24](ranked-prefix-selection.md) はMAWI・CAIDA共通で各30件を選定する。
  `--run` と同じcanonical CSVを選定に渡す。1フローしか持たないPrefixも
  集計・作図され、他の選定方式とPrefixや所属フローが重複し得る。

```bash
# DATASET は選定時と同じローカルIDを使う
RUN=top24-flow-n30  # パケット数順は top24-packet-n30、バイト数順は top24-byte-n30
KS_OUTPUT="results/$DATASET/flow-size-ks-$RUN"
uv run python -m mawi_global_analysis.flow_size_ks aggregate \
  --root "$PWD" --dataset "$DATASET" --run baseline --selection-run "$RUN" \
  --output "$KS_OUTPUT"
uv run python -m mawi_global_analysis.flow_size_ks render --input "$KS_OUTPUT"
```

- コマンドはリポジトリのルートで実行する（`--input` などの相対パスは現在のディレクトリから解釈される）。
- `--skip-content-hash` は大きな入力CSVのSHA-256照合だけを省略する（行数・所属の照合は行う）。
  上位 /24 とOverallのcanonical CSVの実ファイル照合は、この指定時も行う。
- 出力先が既にあれば上書きせず停止する。`render` は一時ディレクトリに全ファイルを作ってから
  `figures/` へ一括で移すので、途中で失敗しても中途半端な出力は残らない。
- `render` の既定の出力先は集計結果ディレクトリ内の `figures/`（`--figures` で変更可）。
  集計結果の3ファイルは変更しない。
- 集計結果ディレクトリは小さい（度数表と統計のみ）ので、Macへコピーしてから `render` してよい。

## 出力

| ファイル | 内容 |
| --- | --- |
| `frequencies.csv` | `distribution, packet_count, frequency`。`overall_ipv4` と各Prefixの正確な整数度数 |
| `prefix_stats.csv` | Prefixごとのフロー数・パケット数・バイト数、KS値（浮動小数と既約分数の分子・分母）、x*、x*での両CDF値（分数） |
| `summary.json` | 入力runのmanifest・config・artifactの識別情報、コードのハッシュとgit commit、両CSVのSHA-256 |
| `figures/flow_size_ks_<key>.pdf` | 論文用（幅150 mm = `ics-thesis.sty` の `\textwidth`）。`<key>` は `ks` / `packets` / `bytes` / `flows` |
| `figures/flow_size_ks_<key>.png` | 上と同じFigureから保存したPNG（300 dpi） |
| `figures/dashboard.html` | プルダウンで並び順を切り替える単体HTML（PNGを埋め込み、下に同じ順の数値表） |

## 図

- 4列のパネル（30件なら8行）。各パネルにOverall（灰）とPrefix（青）のECDFを
  `matplotlib.axes.Axes.ecdf(weights=度数)` で描く。x軸は対数で全パネル共通。
- x* の位置に、2本のCDFの差（= D）を赤い縦線で示す。
- 見出しは「Prefix」「D・x*・n（フロー数）」。順位の番号はIPv4アドレスと紛らわしいので付けない（順位はダッシュボードの表で確認する）。D=0（分布が一致）のときは x* を示さない。並び順は降順、同値はネットワークアドレス順。
- 日本語フォントは原ノ味角ゴシック → ヒラギノ → Noto Sans CJK JP → IPAexゴシックの順に探す。
  見つからなければ停止する（豆腐にしない）。`--font` または `--font-file` で指定できる。
  原ノ味はTeX Liveに含まれるが、matplotlibに登録されていないことが多いので
  `--font-file "$(kpsewhich HaranoAjiGothic-Regular.otf)"` を使う。先に `kpsewhich HaranoAjiGothic-Regular.otf`
  単体でパスが表示されることを確認する（TeX Liveが無い環境では空になり、`--font-file` が空のため停止する）。
  利用できる日本語フォントは `fc-list :lang=ja family` で確認できる。
- PDFはフォントを埋め込む（`pdf.fonttype=42`）。
- 作図前に `summary.json` のハッシュを照合し、全PrefixのKS値を度数から再計算して
  `prefix_stats.csv` と一致することを確認する。

## 基準値：全フローが1パケットのPrefixのD

`metrics.single_packet_distance(overall)` は、全フローが1パケットのPrefixがとるKS値
D = 1 − F_Overall(1)（= 1 − Overallの1パケットフローの割合）を分数で厳密に返す。
x* = 1 で Prefix 側の F(1) = 1 となるため、Overallの度数だけで決まる。現在の図には描かない。

## 他の集計からの再利用

`analyze_run(extra_columns=..., on_chunk=...)` は、KSと同じIPv4フロー・所属（`FlowBatch`）を
チャンクごとに渡す。KSの結果は変わらない。[通信構成](port-composition.md)はこれを使う。

## 証拠の範囲

合成データで上位 /24 の3方式の30件集計、CDFパネルとPDF・PNG・HTMLの生成を検証した。
今回の条件でのMAWI・CAIDA実データの集計と結果の確認は別途行う。
