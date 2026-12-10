# 通信クラス構成（分類と図）

[通信構成](port-composition.md)（`port-composition-v2`）の出力を、手書きの対応表で通信クラス
（web・dns・vpn など）に分類し、KS値 D と並べた図とダッシュボードを作る。
`classify`（選定方法ごとの分類）と `render`（図）は分かれている。どちらも保存済みの出力だけを
読み、フローやPCAPは読まない。入力が小さいので、Macにコピーしてから実行してよい。

## 研究上の定義

| 項目 | 定義 |
| --- | --- |
| 通信クラス | （プロトコル, サービスポート）を、`configs/traffic-classes.yaml` の表で最初に名前を挙げたクラスに割り当てる。表にないポートは `other_wellknown`（`wellknown_max`=1023 以下）か `other_registered`、サービスポートが空欄（判定不能）なら `undetermined` |
| 割合 | フロー数（とパケット数・バイト数）をPrefix（またはOverall）の総数で割る。`undetermined` も分母に含める |
| 主なクラス `dominant_class` | フロー数が最も多いクラス（同数ならクラスの並び順）の割合が `dominant_min_share`（0.5）以上ならそのクラス、未満なら `mixed`。`top_class` は割合によらず最多のクラス |
| 多数のポートへのSYN `many_ports_syn` | Prefix単位の目印。次をすべて満たす：判定できたキーの種類 ≥ 100、最多キーの割合 < 0.05、観測した素のSYNのうちPrefix側が送った割合 ≥ 0.9、1パケットのフローの割合 ≥ 0.8。観測パターンであり、意図は判定しない。クラス構成は変えない。Overallは空欄 |

- 対応表はこの研究で使うクラスだけを手で書いたもので、IANAの登録簿ではない。同じ（プロトコル, ポート）を
  2つのクラスに書くと停止する。`mixed` と3つの予備クラスの名前は使えない。
- 1パケットのフローの割合は、KS出力の `frequencies.csv`（packet_count=1 の度数）から計算する。
- 図に描けるクラスは、予備の3つを除いて8つまで（色を自動生成しないため）。

## 実行

```bash
D=202604081400; R=results/$D
for pair in agurim-ipv4-tcp-udp-v4:agurim-ipv4-tcp-udp-v4 canonical-2stage-flow-t1-h0-v4:canonical-2stage-flow-t1-h0-v4 random24-n30-s20260408:random24-n30-s20260408; do
  uv run python -m mawi_global_analysis.traffic_class classify \
    --composition "$R/port-composition-${pair%%:*}" --ks-bundle "$R/flow-size-ks-${pair##*:}" \
    --output "$R/traffic-class-${pair%%:*}"
done
uv run python -m mawi_global_analysis.traffic_class render \
  --input "$R/traffic-class-agurim-ipv4-tcp-udp-v4" \
  --input "$R/traffic-class-canonical-2stage-flow-t1-h0-v4" \
  --input "$R/traffic-class-random24-n30-s20260408" \
  --output "$R/traffic-class-figures"
```

- `classify` の `--ks-bundle` は、通信構成を集計したときに照合したKS出力でなければ停止する
  （通信構成の `summary.json` に記録された sha256 と比べる）。入力CSVの sha256 も照合する。
- `classify` は、Overallと各Prefixのフロー数・パケット数・バイト数（通信構成の行の合計）が、KS出力の
  `prefix_stats.csv`（Overallは `summary.json`）の値と一致しなければ停止する。ダッシュボードでDと
  並べて描く件数が、Dを計算したのと同じフロー集合のものであることを保証するため。一致したことを
  `summary.json` の `ks_consistency.flows_packets_bytes_match` に記録する。
- `render` の `--input` は1〜3個。選定方法は互いに違い、dataset・run・対応表・Overallが同じでなければ停止する。
- `--rule` で対応表を差し替えられる。全文と sha256 を `summary.json` に記録する。
- 日本語フォントの扱い（`--font`、`--font-file`）は[フローサイズKS](flow-size-ks.md)と同じ。
- 出力先が既にあれば上書きせず停止する。一時ディレクトリで組み立ててから名前を変えて公開する。

## 出力

`classify`（選定方法ごと）：

| ファイル | 内容 |
| --- | --- |
| `class_composition.csv` | Prefix（先頭は `overall_ipv4`）× クラスのフロー数・パケット数・バイト数・割合、server/client のフロー数。全クラスの行を出す（0件も含む） |
| `prefix_classes.csv` | Prefixごとの総数、`dominant_class`・`top_class` と割合、各クラスの割合、判定できたキーの種類、最多キーとその割合、server/client の割合、Prefix側がSYNを送った割合、1パケットの割合、`many_ports_syn`、KS値 D・x*・n |
| `summary.json` | 定義、対応表の全文と sha256、入力2つの sha256、KS出力との件数の一致（`ks_consistency`）、コードの識別情報、出力ファイルの sha256 |

`render`：

| ファイル | 内容 |
| --- | --- |
| `heatmap_<方法>.pdf/.png` | 行 = Overall と各Prefix（D の大きい順）、列 = クラス、色 = フロー数の割合（1%以上はセルに%） |
| `stacked_<方法>.pdf/.png` | 同じ行の100%積み上げ横棒。名前付きのクラスは検証済みの色を固定の順で、予備クラスは灰色（`undetermined` は斜線） |
| `dashboard.html` | 単体のHTML。散布図（色 = 選定方法、◇ = `many_ports_syn`）の縦軸・横軸をプルダウンで選ぶ（下記）。選定方法・最多クラスでの絞り込み、ホバーで値、表示中の点の表（縦軸の値の降順）、上の図（PNG） |
| `figures.json` | 入力の sha256、フォント、各ファイルの sha256 |

### ダッシュボードの散布図の軸

縦軸と横軸は、次の6項目から別々に選ぶ（`dashboard.py` の `AXES`）。初期表示は縦軸 KS値 D、横軸 最多クラスの割合。
「縦横を入れ替え」ボタンで2つを入れ替えられる。

| 項目 | 列（`prefix_classes.csv`） | 軸 |
| --- | --- | --- |
| KS値 D | `ks_distance` | 線形 0〜1 |
| 最多クラスのフロー数の割合 | `top_class_flow_share` | 線形 0〜100% |
| x*（Dが最大となるフローサイズ） | `x_star` | 対数 |
| フロー数 | `flows` | 対数 |
| パケット数 | `packets` | 対数 |
| バイト数 | `bytes` | 対数 |

- 対数軸の範囲は、全選定方法の全点を含む10の累乗の区間（絞り込みで軸は動かない）。目盛りは最大7つで、両端に必ず付く。
- D=0 のPrefixの x* は定義されないので、x* を軸に選ぶとその点は描かず、描かなかった点の数を図の下に示す。
- フロー数・パケット数・バイト数は `classify` でKS出力と一致を確認した値なので、フローサイズKSのダッシュボードの表と同じ値になる。

論文用の図は幅150 mm。行ラベルは「Prefix D=… n=…」で、`many_ports_syn` のPrefixには ◆ を付ける。

## 証拠の範囲

合成データで、対応表の検証、クラス構成と割合の合計、主なクラスと目印の判定、入力のハッシュ照合、
図とダッシュボードの生成（散布図の軸の切り替え、件数のKS出力との照合を含む）を検証した。202604081400 の実データでの分類と結果の確認は別途行う。
