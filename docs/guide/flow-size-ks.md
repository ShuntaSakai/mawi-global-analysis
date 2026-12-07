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

# 2. 作図：4種類の並び順 × PDF/PNG、KS値–フロー数の散布図、dashboard.html を <input>/figures/ に出力
uv run python -m mawi_global_analysis.flow_size_ks render \
  --input results/202604081400/flow-size-ks-<baseline run名>
```

### 別のrunの選定を使う（フロー数基準・Random /24）

`--selection-run <run名>` を付けると、選定Prefixだけをそのrun（2段階Aguri、Random /24など）の
`prefixes.csv`（`selected_for_analysis`）から読み、Overallと全フローは `--run` のrunから読む。
3つの選び方で同じOverall・同じフロー定義を使えるので、Dを公平に比べられる。

- 選定runは `run_manifest.json` の `status=success`、`dataset_id` 一致、`artifacts.prefixes` /
  `artifacts.flow_prefix_membership` のpathとsha256の記録が必要。`prefixes.csv` は常にsha256を照合する。
- 選定runのflowキャッシュやPCAPハッシュは照合しない（古いflowスキーマで選定したrunも使える）。
- 所属は `--run` のフローから src OR dst で再計算し、Prefixごとのフロー数が選定runのnative辺の数と
  一致しなければ停止する（両キャッシュのフロー集合が違うことを意味する）。flow_idの一致は
  `summary.json` の `provenance.selection_run.membership_flow_ids_match` に記録するだけで、停止はしない。
- 選定runの名前・manifestとledgerのsha256・選定方法は `provenance.selection_run` に記録する。
- [Random /24](random-prefix-selection.md) はMAWI・CAIDA共通で各30件を選定する。
  `baseline` と同じcanonical CSVをRandom選定に渡す。1フローしか持たないPrefixも
  集計・作図され、他の選定方式とPrefixや所属フローが重複し得る。

```bash
# DATASET は選定時と同じローカルIDを使う
RUN=random24-n30-s20260408
KS_OUTPUT="results/$DATASET/flow-size-ks-$RUN"
uv run python -m mawi_global_analysis.flow_size_ks aggregate \
  --root "$PWD" --dataset "$DATASET" --run baseline --selection-run "$RUN" \
  --output "$KS_OUTPUT"
uv run python -m mawi_global_analysis.flow_size_ks render --input "$KS_OUTPUT"
```

- コマンドはリポジトリのルートで実行する（`--input` などの相対パスは現在のディレクトリから解釈される）。
- `--skip-content-hash` は大きな入力CSVのSHA-256照合だけを省略する（行数・所属の照合は行う）。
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
| `figures/ks_vs_flow_count.pdf` / `.png` | 横軸に各Prefixのフロー数 n（対数）、縦軸にKS値 D をとった散布図（幅105 mm = 0.7`\textwidth`）。PDFとPNGは同じFigureから保存 |
| `figures/dashboard.html` | プルダウンで並び順を切り替える単体HTML（PNGを埋め込み、下に同じ順の数値表） |

## 図

- 4列のパネル（Randomの30件なら8行）。各パネルにOverall（灰）とPrefix（青）のECDFを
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
- 散布図 `ks_vs_flow_count` は1 Prefix = 1点で、n と D はパネル見出しと同じ検証済みの値を使う。フローが無いPrefix（D が定義されない）は描かず、`figures.json` の `ks_vs_flow_count_excluded_prefixes` に記録する。D=0 の点は描く。点にPrefix名は付けない（対応はダッシュボードの表で確認する）。x軸は対数で、範囲はデータの最小・最大の1.6倍の余白。
  図の上端（D>1の空き帯、点と重ならない）に Spearman 順位相関 ρ（同順位は平均順位）と点数を書く。記述統計としてのみ示し、p値は計算しない（選定方式ごとに観測したPrefix群の記述に用いるため）。点が3未満、または n か D が全て同じ値のときは「定義できない」と表示する。値は `figures.json` の `ks_vs_flow_count_spearman` にも記録する。
- 作図前に `summary.json` のハッシュを照合し、全PrefixのKS値を度数から再計算して
  `prefix_stats.csv` と一致することを確認する。

## 選定方式の重ね描き（段階表示）

通信量基準・フロー数基準・Random /24 など、選び方の違う集計結果を **同じ軸** の
KS値–フロー数散布図に重ねる。`--series` を重ねたい順に並べると、段階 k の図には
最初の k 個の選び方を描く（スライドで1つずつ足していく用途）。

```bash
uv run python -m mawi_global_analysis.flow_size_ks overlay \
  --series 通信量基準=results/202604081400/flow-size-ks-agurim-ipv4-tcp-udp-v4 \
  --series フロー数基準=results/202604081400/flow-size-ks-canonical-2stage-flow-t1-h0-v4 \
  --series ランダム/24=results/202604081400/flow-size-ks-random24-n30-s20260408 \
  --output results/202604081400/flow-size-ks-overlay-random24-n30-s20260408 \
  --font-file "$(kpsewhich HaranoAjiGothic-Regular.otf)"
```

- 各集計結果は `render` と同じく、ハッシュ照合と全KS値の厳密な再計算をしてから描く。
- 重ねる集計結果は `dataset_id`・`run_name`（フローを読んだrun）・Overallの集計値と度数が
  すべて一致しなければ停止する（Overallが違うとDを比べられないため）。`--selection-run` で
  同じ `--run` から集計した結果どうしなら一致する。
- 段階の図はどれも同じ大きさ・同じ軸範囲になる。x軸の範囲は全ての選び方の n の最小・最大
  （1.6倍の余白）から1回だけ決める。凡例には全ての選び方の行を最初から確保し、まだ描かない
  選び方の行は透明にする。スライドで切り替えても点や軸が動かない。
- 色と形は選び方の順に固定（青・丸、橙・三角、緑・四角、赤紫・菱形。最大4つ）。点は白抜きで、
  別の選び方の点が同じ位置に重なっても両方見える。
- 凡例の各行に件数と、その選び方の中での Spearman ρ を書く（記述統計、p値なし）。選び方をまたいだ
  ρ は計算しない。
- 同じ選び方の中で n と D が厳密に一致する点（例：Random /24 の「1フロー・1パケット」の/24）は
  1点に重なる。図には件数を書かず、`overlay.json` の `coincident_points` に記録する。
- `--single-packet-line` を付けると、全フローが1パケットのPrefixがとるD（= 1 − F_Overall(1)）を
  破線で描き、凡例に値を書く。x* = 1 で Prefix 側の F(1) = 1 のときの D で、Overallの度数だけから
  厳密に決まる。
- 出力先が既にあれば停止する。一時ディレクトリに全部作ってから一括で移す。

| ファイル | 内容 |
| --- | --- |
| `ks_vs_flow_count_overlay_stage<k>.pdf` / `.png` | 段階 k（最初の k 個の選び方）。幅105 mm。PDFとPNGは同じFigureから保存 |
| `overlay.json` | 各選び方のラベル・集計結果のパスと `summary.json` のsha256・選定run名・件数・ρ・重なった点、x軸範囲、破線の値（分数）、段階ごとのファイルとsha256 |

対数軸の目盛りは、範囲が2桁未満（右端/左端 < 100）のときは 2×10^k と 5×10^k にもラベルを付ける
（`render` の散布図も同じ。範囲が狭いと 10^6 しか表示されなかったため）。

## 証拠の範囲

合成データでRandom 30件の集計、CDFパネルとPDF・PNG・HTMLの生成を検証した。
今回の条件でのMAWI・CAIDA実データの集計と結果の確認は別途行う。
