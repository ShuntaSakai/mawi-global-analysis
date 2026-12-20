# 通信クラス構成（分類と図）

[通信構成](port-composition.md)（`port-composition-v2` または `port-composition-v3`）の出力を、手書きの対応表で通信クラス
（web・dns・vpn など）に分類し、KS値 D と並べた図とダッシュボードを作る。
`classify`（選定方法ごとの分類）と `render`（図）は分かれている。どちらも保存済みの出力だけを
読み、フローやPCAPは読まない。集計出力をMacにコピーして実行できる。

## 研究上の定義

| 項目 | 定義 |
| --- | --- |
| 通信クラス | v3で `class_only` がある行はそのクラスを使う。サービスポートがある場合は（プロトコル, サービスポート）を対応表で引く。表にないポートは `other_wellknown`（`wellknown_max`=1023 以下）か `other_registered`。ポートとクラスが両方空欄の行は `undetermined` |
| 割合 | フロー数（とパケット数・バイト数）をPrefix（またはOverall）の総数で割る。`undetermined` も分母に含める |
| 主なクラス `dominant_class` | フロー数が最も多いクラス（同数ならクラスの並び順）の割合が `dominant_min_share`（0.5）以上ならそのクラス、未満なら `mixed`。`top_class` は割合によらず最多のクラス |
| 多数のポートへのSYN `many_ports_syn` | Prefix単位の目印。次をすべて満たす：判定できたキーの種類 ≥ 100、最多キーの割合 < 0.05、観測した素のSYNのうちPrefix側が送った割合 ≥ 0.9、1パケットのフローの割合 ≥ 0.8。観測パターンであり、意図は判定しない。クラス構成は変えない。Overallは空欄 |

- 対応表はこの研究で使うクラスだけを手で書いたもので、IANAの登録簿ではない。同じ（プロトコル, ポート）を
  2つのクラスに書くと停止する。`mixed` と3つの予備クラスの名前は使えない。
- 1パケットのフローの割合は、KS出力の `frequencies.csv`（packet_count=1 の度数）から計算する。

### Phase 1 のサービス候補

`web`、`dns`、`mail`、`remote`、`vpn`、`ntp` に次の3クラスを加え、
名前付き9クラスと予備3クラスの計12クラスを使う。
HTTP/3 を考慮し、TCP/80・443・8080・8443 と UDP/443 を `web` にまとめる。
UDP/443 の全フローが HTTP/3 とは限らない。旧13クラス表は `configs/traffic-classes-web13.yaml` に保存した。

| クラス | TCP | UDP | ポートの選定根拠 |
| --- | --- | --- | --- |
| `realtime` | 3478, 5349, 5060, 5061 | 3478, 5349, 5060, 5061 | STUN/TURN（3478・5349）、SIP/SIPS（5060・5061） |
| `file_transfer` | 20, 21, 139, 445, 873, 989, 990 | — | FTPデータ・制御（20・21）、SMB関連（139・445）、rsync（873） |
| `database` | 1433, 1521, 3306, 5432, 6379, 11211, 27017 | — | MySQL（3306）、PostgreSQL（5432）、Redis（6379）、MongoDB（27017） |

ポートをサービス候補の手掛かりにする。別用途でのポート使用や非標準ポートでの通信もあるため、
対応表だけで実際のアプリケーションプロトコルを特定することはできない。Teams・Zoomなどの製品固有ポートは表の対象外。
ポートの参考資料は [IANA登録簿](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml) と [TURNのRFC 8656](https://www.rfc-editor.org/rfc/rfc8656.html#section-5)。

サービス分類と観測された通信行動は独立した分析軸として扱う。Phase 1ではサービス候補の対応表を拡張する。
Phase 2 では[クラス別フローサイズ分布と構成比調整](#phase-2-のフローサイズ分布)を扱う。
`many_ports_syn` は Prefix 単位の目印として表示する。

## 実行

### Web12

#### 現行の5方式

Linuxのリポジトリルートで実行する。CAIDAでは `SITE=caida` を指定する。

```bash
SITE=mawi
bash scripts/rerun-web12.sh "$SITE" --with-byte --check-only
tmux new-session -d -s "web12-$SITE-byte" "bash scripts/rerun-web12.sh $SITE --with-byte"
tail -f "logs/web12-$SITE-byte.log"
# 中断後
bash scripts/rerun-web12.sh "$SITE" --with-byte --resume
```

下記の4組のKSと `results/$DATASET/top24-service-port-v3-web12/<方式>/{composition,classes,sizes}`
を読み取り専用で検証する。入力の来歴、選定台帳またはKSの所属検証履歴、規則、集計ファイルと
依存先のハッシュを照合する。旧HTMLは使わない。既存の4方式と同じロックを使う。
`--check-only` は未作成のbyte選定・KSを許容する。既存byte選定は再構築検証するため時間と作業領域が必要。

通常実行は不足する `top24-byte-n30` と `flow-size-ks-top24-byte-n30` を生成・検証し、
`results/$DATASET/top24-service-port-v3-web12-byte/top24_byte/` にv3・Web12・Phase 2を集計する。
旧13クラスとの比較はbyteでは `skipped`。5番目に「バイト数上位 /24」を追加し、
同じ新出力ルートに `figures/dashboard.html` と `size-report/index.html` を生成する。
評価対象はNative、サイズは双方向パケット数、構成比の重みはフロー数のまま。

旧Web12集計が欠損・不一致なら原因を確認する。KSと基準入力が正常であれば、該当方式ごとに
`--rebuild top24_packet` などを事前確認・実行・再開に同じように追加する。
その方式の3集計だけを新出力ルートで作り直す。旧KS自体の不一致は先に解決する。
`REUSED`、`VERIFIED`、最後の `DONE` または `FAILED` をログで確認する。

#### 従来の4方式

各 Linux PC のリポジトリルートから Bash・flock・uv で実行する。CAIDA では `mawi` を `caida` に替える。

```bash
bash scripts/rerun-web12.sh mawi --check-only
bash scripts/rerun-web12.sh mawi
# 中断後
bash scripts/rerun-web12.sh mawi --resume
```

- [本番の入力パス](ranked-prefix-selection.md#mawiとcaidaの本番実行)を使い、両PCとも
  `results/$DATASET/flow-size-ks-<run>` の4組と、基準run、canonical CSV、選定台帳を用意する。
  MAWIのフロー数基準のKSディレクトリ末尾は `-v4`、記録された選定runは `canonical-2stage-flow-t1-h0`。
  選定manifestの変更・欠損には下記の保存済み選定の検証を適用する。
- `--check-only` はCSV全体のハッシュ計算とKS度数の検算を含む。集計・描画は行わない。
  日本語フォントは `~/fonts/HaranoAjiGothic-Regular.otf` を優先し、なければ自動検出する。
  `data/iana/service-names-port-numbers-2026-12-10.csv` があれば登録情報を表示する。
- v3 は推定時に表のハッシュを固定するため、旧ポート構成も再集計する。UDP/443 は名前付きで、
  1024以上の `preferred` の対象外。同一フローの両端は同じプロトコルであり、旧 web は TCP のみ、
  旧 quic は UDP/443 のみなので `same_class` の成立条件は変わらない。
  Phase 2 は統合後の度数から Web の CDF を作り、Prefix のフロー数構成比で Overall の各クラスの CDF を重み付けする。
- `volume`、`flow_count`、`top24_flow`、`top24_packet` の順に Native Prefix のみを処理する。
  出力は `results/$DATASET/top24-service-port-v3-web12/<方式>/{composition,classes,sizes}`。
  統合表示は同じ出力ルートの `figures/dashboard.html` と `size-report/index.html`。
- `tail -f logs/web12-mawi.log` で進捗を確認する。再開時は保存済みの規則・入力来歴・CSV・描画ファイルを照合する。
  不一致時は上書きせず停止する。破損した新出力は依存する後続出力と一緒に別名で保管してから再開する。
- 旧 `top24-service-port-v3/size-report/summary.json` の inputs が指す集計があれば、方式ごとに
  Overall・各Prefixで旧 web と quic の度数を足し、新 web と照合する。他クラスの度数、選定、元の KS も照合する。
  ログで4方式の `Web13 -> Web12 matched` を確認する。旧集計がない場合は `comparison skipped` と記録する。
  調整後の距離と減少量は新旧の `composition_adjusted_ks.csv` の `d_adjusted`、`delta_d` で比較する。

### 各コマンドの検証

- `classify` の `--ks-bundle` は、通信構成を集計したときに照合したKS出力でなければ停止する
  （通信構成の `summary.json` に記録された sha256 と比べる）。入力CSVの sha256 も照合する。
- `classify` は、Overallと各Prefixのフロー数・パケット数・バイト数（通信構成の行の合計）が、KS出力の
  `prefix_stats.csv`（Overallは `summary.json`）の値と一致しなければ停止する。ダッシュボードでDと
  並べて描く件数が、Dを計算したのと同じフロー集合のものであることを保証するため。一致したことを
  `summary.json` の `ks_consistency.flows_packets_bytes_match` に記録する。
- `render` の `--input` は1〜5個。選定方法は互いに違い、dataset・run・対応表・Overallが同じでなければ停止する。
- `--rule` で対応表を差し替えられる。全文と sha256 を `summary.json` に記録する。Phase 1の出力例では
  `-classes-v2` は旧ポート構成から分類した出力のディレクトリ名に使っていた。データスキーマは `traffic-class-v1` のままで、既存の7クラスのbundleも描画できる。
  新旧の分類結果を比較する場合は、同一の通信構成とKSのbundleを使う。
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

論文用の図は幅150 mm。積み上げ棒の追加色は `realtime` が赤（`#ec4647`）、`file_transfer` が茶（`#7d4b2d`）、
`database` が紺（`#263e78`）。12クラスのヒートマップでは列ラベルを70度傾け、積み上げ棒の凡例は4列で図の下に置く。
行ラベルは「Prefix D=… n=…」で、`many_ports_syn` のPrefixには ◆ を付ける。

## 証拠の範囲

MAWI・CAIDAのデータセットIDを使用した合成bundleで、新旧ルールの分類、各PrefixとOverallの件数・KS値の一致、
13クラスの図とダッシュボード、旧bundleのポート詳細を検証した。MAWI 202604081400の旧ダッシュボードに保存された
Overallのポート別件数から新規3クラスの件数を確認した。元のbundleを使う実データの `classify`・`render` は別途行う。

## 通信クラス・ポート詳細分析

`render` に `--input` ごとに対応する `--composition` を1つ指定すると、ダッシュボードの下部に
ポート詳細が加わる。対応付けには dataset・run・selection run・選定方法と manifest の
SHA-256 を使うため、引数の順序は任意。従来どおり `--input` のみでも散布図と論文用の図を生成できる。

### IANA登録簿の保存

[IANA公式登録簿](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml)
のCSVと取得記録を一緒に保存する。例えば以下を実行し、生成したファイルを `--iana-registry` に指定する。
実験を再現する場合は保存した同じCSVと取得記録を使う。

```bash
SNAPSHOT="data/iana/$(date -u +%Y%m%dT%H%M%SZ)"
IANA="$SNAPSHOT/service-names-port-numbers.csv"
URL=https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv

mkdir -p data/iana
mkdir "$SNAPSHOT" &&
  curl --fail --location --remove-on-error --output "$IANA" "$URL" &&
  uv run python - "$IANA" "$URL" <<'PY'
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys

csv_path = Path(sys.argv[1])
record = {
    'source_url': sys.argv[2],
    'retrieved_at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
    'sha256': hashlib.sha256(csv_path.read_bytes()).hexdigest(),
}
with csv_path.with_suffix('.csv.json').open('x', encoding='utf-8') as stream:
    json.dump(record, stream, indent=2)
    stream.write('\n')
PY
```

隣接する `<ファイル名>.csv.json` があれば SHA-256、公式URL、タイムゾーン付き取得日時を確認し、
使用した登録簿の情報を `figures.json` とHTMLに記録する。CSVだけを指定した場合はハッシュを計算し、
取得日時は欠損として記録する。`--iana-registry` を省略してもポート番号と件数を閲覧できる。
レンダリング時と閲覧時はオフラインで動作する。

### 保存済み集計からポート詳細を生成

`render` の `--input` ごとに対応する `--composition` を1本指定する。
[4方式の実行例](ranked-prefix-selection.md#両pcで実行する共通コマンド)では、両方の上位 /24
と既存2方式のポート構成を使う。ポート番号・プロトコル・登録情報の扱いは共通。

### 詳細の読み方と整合性

- 選定方法とCIDRの組を選ぶ。Overallは各入力の **Overall行** から作り、プロトコル・ポート別の
  フロー数・パケット数・バイト数が一致するときに共有する。同じフローが複数のPrefixに属しうる。
  各入力の元runのmanifestとキャプチャのハッシュ、保存済みのサービスポート判定ルールの一致も確認する。
- 各対象の同一（プロトコル, サービスポート）の件数をrole間で合算する。traffic-class の
  `summary.json` に保存された分類表の全文とハッシュを使い、全クラスの3指標を
  `class_composition.csv`、全クラス合計を `prefix_classes.csv` と照合する。入力manifestとCSVの
  ハッシュ、各行の識別情報も照合し、不一致なら出力前に停止する。
- 使用する指標を選ぶとクラス構成、表の順位、クラス内・対象全体の割合が更新される。割合は
  整数の件数から求め、分母が0なら「—」とする。各表は展開後に最大10行ずつ表示する。
  検索は表示行を絞り込み、順位と分母は集計対象全体に対する値を保つ。CSV出力には検索条件や
  ページにかかわらず対象の全行が入る。件数は正確な十進表記で出力する。
- `other_registered` は IANAの区分と割当状況で展開できる。IANAはプロトコル別の単一ポート・
  範囲を照合して、該当するサービス名と説明を表示する。プロトコル指定のない記録は固有記録が
  ない場合に使い、明記された未割当・予約済みと、割当を判断できない記録や記載のないポートを
  区別する。複数の記録で割当状況が一致しない場合は「その他・登録情報不明」と表示する。
  IANAの情報は通信クラスの構成比に影響しない。
- `undetermined` はサービスポート空欄の TCP・UDP 別件数。Overall の両端ポートを調べる場合は、
  canonical `flows.csv` を使う以下の追加診断を実行する。

### Overall の `undetermined` 診断と UDP/3389 の比較

この診断は旧13クラス専用。実行例の `--rule` には当時の UDP/3389 修正後の45件の表を指定する。
修正後の表では UDP/3389 を `remote` に分類する。保存済みのポート構成と対応する KS を使って
`classify` を再実行し、修正後の分類を新しいディレクトリに出す。既存の13クラスの出力が修正前の比較対象になる。
次の例は通信量基準を使う。再描画時に他の選定方式も表示する場合は、修正後の分類と対応するポート構成を
`--input` と `--composition` に追加する。診断はデータセットごとに1回実行する。

```bash
R=results/202604081400
S=agurim-ipv4-tcp-udp-v4
COMP="$R/port-composition-$S"
BEFORE="$R/traffic-class-$S-classes-v2"
AFTER="$R/traffic-class-$S-classes-udp3389"
AUDIT="$R/traffic-class-undetermined-udp3389"
IANA=data/iana/service-names-port-numbers-2026-12-10.csv

uv run python -m mawi_global_analysis.traffic_class classify \
  --composition "$COMP" --ks-bundle "$R/flow-size-ks-$S" --rule "${RULE45:?45件の旧表を指定}" --output "$AFTER"

uv run python -m mawi_global_analysis.traffic_class audit-undetermined \
  --before "$BEFORE" --after "$AFTER" --composition "$COMP" \
  --iana-registry "$IANA" --output "$AUDIT"

uv run python -m mawi_global_analysis.traffic_class render \
  --input "$AFTER" --composition "$COMP" --iana-registry "$IANA" \
  --undetermined-audit "$AUDIT" --output "$R/traffic-class-figures-port-details-udp3389"
```

診断はポート構成のマニフェストが記録した canonical CSV を読む。記録が相対パスの場合は `--root`（既定はカレントディレクトリ）を基準にする。ファイルを移動した場合は `--flows` でパスを指定する。
記録済み SHA-256 があれば内容を照合し、旧出力ではサイズと更新時刻を照合する。今回観測した SHA-256 は
診断の `summary.json` に記録する。CSV は `--chunksize`（既定50万行）単位で読み、ポート組集計には
出力先と同じファイルシステム上の一時 SQLite を使う。診断は既存のサービスポート判定を適用した Overall の
IPv4 TCP/UDP のみを対象とする。修正前後の13クラス合計と各クラス、変更前後の `undetermined`、診断の
TCP/UDP 別合計を、保存済みのポート構成と照合してから公開する。

| ファイル | 内容 |
| --- | --- |
| `undetermined_summary.csv` | TCP/UDP × 5区分のフロー数・パケット数・バイト数。片方のみ既知、両端同一クラス、両端異なるクラス、両端とも対応表外で0〜1023を含む、その他 |
| `undetermined_port_pairs.csv` | 全ポート組の件数、クラス候補、反対プロトコルの参考クラス、IANA 登録名。小さいポート番号を A とする |
| `undetermined_top20.csv` | TCP/UDP 別の3指標それぞれの上位20組。同数はポート番号の昇順 |
| `tcp_only_iana.csv` | 修正前の表で同じ番号が UDP に定義されていなかった25件の IANA 照合。同一サービスは TCP と UDP の割当済みサービス名の共通部分で判断 |
| `summary.json` | 入力・出力のハッシュ、照合結果、UDP/3389 の移動件数 |

`dashboard.html` の `undetermined` 欄で、既存の集計指標から上位ポート組の並び順と割合の分子・分母を切り替えられる。
5区分と上位組の割合に使う分母は、同じ指標での TCP/UDP 合算の `undetermined` 全体と Overall 全体。
「対応表外の観測ポート」では上位外のポートも検索できる。たとえば UDP/80 の IANA 名 `http` と TCP/80 の
`web` を参考情報として表示する。クラス候補は通信クラス構成に反映されない。Prefix 選択時は当該 Prefix の
TCP/UDP 別件数が出る。`--undetermined-audit` なしでも従来の bundle を描画できる。

## サービスポート推定規則の比較（A・B・C）

| 条件 | 対応表とサービスポート規則 | 成果物 |
| --- | --- | --- |
| A | 45件、旧規則 | UDP/3389修正後の保存済み `traffic-class-*-classes-udp3389` を再利用 |
| B | 52件、旧規則 | 保存済みのv2ポート構成とKSから通信クラスを再分類 |
| C | 52件、改善規則 | canonical `flows.csv` と保存済み選定・KSからv3ポート構成、通信クラス構成、クラス別フローサイズを集計 |

`--compare-legacy` はBと同じv2ポート構成を指定し、Cの集計時にOverallの全フローへ旧規則と
改善規則を適用する。出力 `service_port_changes.csv` は変更前後のクラス・判定根拠・ポート番号変更の有無
の組ごとのフロー数・パケット数・バイト数。`summary.json` の `comparison` に全クラス間の移動、
判定根拠別件数、`undetermined` の前後件数と削減率、変更件数のOverall比を保存する。
ポート番号変更には空欄との間の変化を含む。空欄のまま `class_only` が付くフローはクラス変更に含める。
削減率は「前−後」を変更前の `undetermined` で割り、Overall比は同じ指標での全体を分母とする。
分母がゼロの割合は空欄。移動表の前後のクラス別合計はBとCの構成と照合する。

規則Cの既存bundleを再利用し、新しい2方式だけを集計するコマンドは
[上位 /24 選定ガイド](ranked-prefix-selection.md#mawiとcaidaの本番実行)を参照。
既に保存したOverallのA・B・C比較は、対応するvolumeのv3ポート構成bundleから表示する。

A・B・Cの比較自体を新規に作る場合は、同じデータセットのvolumeのKSとv2ポート構成を使う。
CAIDAでは `R` を対象データセットの保存先に設定する。

```bash
R=results/202604081400
BASE=agurim-ipv4-tcp-udp-v4
KS="$R/flow-size-ks-$BASE"
LEGACY="$R/port-composition-$BASE"
RULE=configs/traffic-classes-web13.yaml
OUT="$R/service-port-rule-comparison"

(
  set -e
  mkdir "$OUT"
  uv run python -m mawi_global_analysis.traffic_class classify \
    --composition "$LEGACY" --ks-bundle "$KS" --rule "$RULE" --output "$OUT/B"
  uv run python -m mawi_global_analysis.port_composition aggregate \
    --root "$PWD" --dataset "${R##*/}" --ks-bundle "$KS" --selection-method volume \
    --class-rule "$RULE" --compare-legacy "$LEGACY" --output "$OUT/composition-C"
  uv run python -m mawi_global_analysis.traffic_class classify \
    --composition "$OUT/composition-C" --ks-bundle "$KS" --output "$OUT/C"
  uv run python -m mawi_global_analysis.traffic_class render \
    --input "$OUT/C" --composition "$OUT/composition-C" --output "$OUT/figures"
)
```

## Phase 2 のフローサイズ分布

`mawi_global_analysis.traffic_class_size aggregate` は選定方法ごとに KS、ポート構成 v2 または v3、
Phase 1 の同一クラス表の bundle と、KS が参照する保存済み run・canonical flow CSV を使う。
集計ルールは2種類とも入力 bundle に保存された全文と SHA-256 を使う。範囲は canonical 双方向
IPv4 TCP/UDP の全フロー。サイズは `packet_count`。各 native Prefix は `src_ip OR dst_ip` で
数え、同じ Prefix 内の両端は1件、別々の Prefix に属するフローはそれぞれ1件となる。

新しい2方式の集計手順と、保存済みの既存2方式を含む描画コマンドは
[4方式の実行例](ranked-prefix-selection.md#両pcで実行する共通コマンド)を参照。
同じPrefixが複数方式に含まれていても、ダッシュボードでは方式とPrefixの組を選べる。

### 保存済み選定の再利用

両方の aggregate で、`--use-saved-selection` の適用には所属ファイルのハッシュ・Prefix ごとの所属件数・
flow_id 指紋の過去の照合成功が必要となる。canonical CSV から所属を再計算し、各 Prefix の
集計値・度数・KS と native 所属総件数を照合する。

- 別の選定 run の `run_manifest.json` が欠損している場合は、保存済み KS の native Prefix 一覧を使う。
  来歴には所属台帳と flow_id 指紋の直接照合を行えなかったことを記録する。
- manifest が存在してハッシュが異なる場合は、現在の manifest に従って両台帳を読み込む。
  Prefix 台帳と所属台帳の実ファイルの SHA-256 が保存済み KS と一致し、選定順序と再計算した
  所属件数・flow_id 指紋の照合にも成功すれば続行できる。

過去の記録は `provenance.selection_run` に、適用理由と照合結果は `provenance.selection_reuse` に保存する。
manifest のハッシュ不一致を許容したときは、旧・現行の両 SHA-256 も記録する。
上位 /24 では、保存済み選定の基準・順位とcanonical CSV・入力キャプチャの来歴も照合する。

```bash
R=results/202604081400
RUN=canonical-2stage-flow-t1-h0-v4
uv run python -m mawi_global_analysis.traffic_class_size aggregate \
  --root "$PWD" --use-saved-selection \
  --ks-bundle "$R/flow-size-ks-$RUN" \
  --composition "$R/port-composition-$RUN" \
  --traffic-class "$R/traffic-class-$RUN-classes-v2" \
  --output "$R/traffic-class-size-$RUN"
```

| 集計出力 | 内容 |
| --- | --- |
| `class_frequencies.csv` | Overall または Prefix × 通信クラス × パケット数の正確な整数度数。空クラスに度数行は出ない |
| `class_size_stats.csv` | クラスごとのフロー・パケット・バイト数とフロー数構成比、平均、標本中央値、1パケットと3パケット以下の件数・クラス内割合、同一クラスの Overall との記述的 KS 距離と最大差位置。空クラスの平均・中央値・クラス内割合・KS は空欄 |
| `composition_adjusted_ks.csv` | Prefix の総数、元の Overall・調整後の Overall・観測 Prefix の対ごとの KS 距離と最大差位置、`delta_d = d_original - d_adjusted`。`exact_*` は距離の正確な有理数 |
| `summary.json` | 入力・ルール・集計の定義と来歴、検証結果、コードの識別情報、出力の行数とハッシュ |

集計は `--chunksize` で指定した件数（既定は 500,000）ずつ、フロー CSV を選定方法ごとに1回解析する。
ハッシュ照合用の読み取りは別に行う。旧 manifest に canonical CSV の SHA-256 がない場合は、保存済み KS の
ファイルサイズ・更新時刻と照合し、Phase 2 が観測したハッシュを記録する。旧入力をコピーする場合は更新時刻も保存する。サイズごとの度数を KS と、クラス別のフロー・パケット・バイト数を
Phase 1 と完全一致させてから bundle を公開する。

調整後の Overall は、Overall のクラス内 CDF に観測 Prefix のフロー数構成比を掛けた和。
整数に換算した重みにより、各比較対の全 support 上で記述的 KS 距離を正確に評価する。
最大差位置は同値なら最小の `packet_count` を使う。KS が 0 のときも同じ規則を適用する。
`delta_d` は正なら縮小、負なら拡大を表す。距離は加法的でないため、差分を原因別の寄与率として扱えない。

### Web12 の補助条件（未確立 TCP フローの除外）

主解析は除外なしのまま残す。固定した各 Native Prefix と Overall の差が、観測上の
未確立 TCP フローを両方から除くとどれだけ変わるかを記述する。再選定は行わない。

- IPv4 TCP のうち `packet_count - syn_count - rst_count == 0` のフローだけを除く。
  双方向の `syn_count` は SYN-ACK を含むため、`syn_ack_count` は別に引かない。
  SYN のみ、SYN-ACK のみ、RST のみ、SYN→RST、SYN→SYN-ACK→RST が該当する。
  負の値は残す。UDP はすべて残す。
- service-port-v3 と Web12 の12クラス表を使い、IPv4 の送信元または宛先が同じ CIDR 内なら
  1件と数える。UDP/443 を含む Web の度数を合算してからクラス内で正規化する。
  除外後の Overall のクラス内 CDF と除外後の Prefix のフロー構成比で調整する。
  1件でも残れば集計し、0件では件数と除外率を残し、KS、最大差位置、1パケット割合は空欄にする。

#### Linux PC での実行

リポジトリのルートから該当する1行を実行する。

```bash
uv run python -m mawi_global_analysis.web12_exclusion 202604081400 --pcap
uv run python -m mawi_global_analysis.web12_exclusion caida-20240718-1900-15m --pcap
```

- 観測区間は [web-flow-anatomy](web-flow-anatomy.md) と同じ方法を使う。
  `--pcap` は基準 run の入力（CAIDA は MPLS 除去後）を SHA-256 で照合し、記録順で
  先頭と末尾の時刻を両端に含める。移動した場合は `--pcap PATH` を使う。
  canonical の `flows.csv` の隣に対応する `capture_window.json` があれば
  `--pcap` を省いて使える。別の場所なら `--capture-window PATH` を指定する。
  JSON は入力ハッシュと900秒の区間を照合し、開始を含み終了を含まない。
- web-flow-anatomy を実行済みなら、上記の `--pcap` を `--anatomy-window` に替えると
  `results/<dataset ID>/web-flow-anatomy-v1/summary.json` の `capture_window` を再利用できる。
  `capture_sha256` が基準 run の `input.sha256` と一致することを確認し、開始・終了時刻と
  `end_inclusive` をそのまま使う。PCAP の再走査は行わず、参照した summary のパスと
  SHA-256 を出力の `anatomy_summary` に記録する。`--pcap`、`--capture-window` との併用はできない。
- `results/<dataset ID>/` の `agurim-ipv4-tcp-udp-v4` と Web12 の保存済み
  `<方式>/sizes/` を使う。方式ごとに `top24-service-port-v3-web12-byte/` にある再集計版を
  優先し、なければ `top24-service-port-v3-web12/` を読む。volume、flow_count、
  top24_flow、top24_packet の4方式は必須で、top24_byte は保存済みなら含める。
  4方式の Prefix 集合、基準 manifest、canonical CSV、クラス規則、サービス判定規則を
  web-flow-anatomy と同じ固定 SHA-256 で確認する。上位 /24 は保存済みの順位・基準・
  入力のハッシュも照合する。選定台帳・所属 ID の照合履歴は主解析の記録を使う。
- ハッシュ確認後、CSV を既定25万行ずつ（`--chunksize` で変更可）1回解析する。
  共通 CIDR は1回集計し、除外なしの3 CSV の全列を方式ごとに保存済み Phase 2 と照合する。
  Overall・各 Prefix とそれぞれの全クラスで「除外前＝除外後＋除外件数」を検算する。
  不一致なら公開せず停止する。既存の出力先は上書きしない。
- 所要時間は SSD で CSV 照合・集計に MAWI 約15〜45分、CAIDA 約1〜3時間を想定する。
  [既存集計の実績](caida-ingest.md)とフロー数からの概算で、この処理の実測値ではない。
  `--pcap` では別に入力ハッシュ確認と全パケットの走査が必要になる。毎秒20万〜40万件なら
  1億件ごとに約4〜8分、CAIDA の約74億件で約5〜10時間を加える。
  新しい度数表の行数は除外前以下。追加の空きは入力各方式の `sizes/` の合計に
  100 MiB の余裕を足した量を目安とし、MAWI 1 GiB、CAIDA 2 GiB 程度を見込む。
  展開済み PCAP やフローのコピーは作らない。任意の描画分は別途必要。

#### 出力と解釈

`results/<dataset ID>/top24-service-port-v3-web12-unestablished-excluded-v1/` 以下に出力する。
`<方式>/sizes/` は除外後の Phase 2 bundle。比較 CSV の `overall_ipv4` は方式欄が空の共通行で、
Prefix は方式と CIDR の組で識別する。

| ファイル | 内容 |
| --- | --- |
| `exclusion_summary.csv` | 除外前後・除外分のフロー数とパケット数、各除外率（除外分÷除外前）、前後の1パケット割合、`empty_after` |
| `exclusion_by_class.csv` | 0件のクラスも含む12クラスの除外前後と除外分のフロー数 |
| `before_after_ks.csv` | 各 Prefix の前後のフロー数、調整前と調整後の D と x*（`_before` は保存値、`_after` は再計算値）。`decrease_original` と `decrease_adjusted` はそれぞれ除外前の D − 除外後の D |
| `edge_cases.csv` | Overall 全体（`all`）と各クラスで、除外分の開始後10秒以内の開始、終了前10秒以内の終了、両方に該当する RST のみのフロー、残存 TCP のうち SYN・RST なしの1パケット、差し引きが負になる TCP を計数。10秒ちょうどを含む |
| `summary.json` | 入出力・規則・Prefix 集合のハッシュ、定義、観測区間、コードのハッシュと Git commit・未コミット変更の有無、方式別照合と検算結果。Prefix 集合は web-flow-anatomy と同じ方法で全採用方式をまとめてハッシュする |

D の減少量は正なら差が縮小し、負なら拡大したことを表す。Overall と Prefix の両方が変わり、
最大差位置も動き得るため、因果的な寄与率には換算できない。UDP の確立状態は扱わない。
SYN も RST も付かない ACK だけの通信は残る。1パケットの診断列は ACK フラグを要求しない。
区間の端や片方向観測では接続の一部しか見えず、実際は確立した接続も除外し得る。
SYN と RST が同じパケットに付くと二重に引かれ、通常パケットと相殺して差が0になる場合もある。
診断件数は誤判定の可能性を点検する目安であり、誤判定件数そのものは分からない。

既存ダッシュボードで除外後だけを描画する例（CAIDA では `DATASET` を置き換える）。

```bash
DATASET=202604081400
OUT="results/$DATASET/top24-service-port-v3-web12-unestablished-excluded-v1"
inputs=()
for method in volume flow_count top24_flow top24_packet top24_byte; do
  if [[ -d "$OUT/$method/sizes" ]]; then inputs+=(--input "$OUT/$method/sizes"); fi
done
uv run python -m mawi_global_analysis.traffic_class_size render "${inputs[@]}" \
  --traffic-class web --output "$OUT/size-report"
```

### 保存済み bundle のダッシュボード

[4方式の `render` コマンド](ranked-prefix-selection.md#両pcで実行する共通コマンド)は、保存済み Phase 2 bundle だけで実行できる。`index.html` をローカルブラウザで
開くと、選定方法・Prefix・クラスを切り替えられる。Prefix を変更するとフロー数ベースの構成比、2つの CDF、
KS の数値と一覧の選択行が連動する。クラスの選択はクラス別 CDF とその統計に反映される。CDF の x* における
最大差マーカーは正の KS に表示し、調整前後の図では表示するマーカーを選べる。

KS 散布図の点と一覧表の行からも Prefix を選べる。重なった点を選ぶと、候補の Prefix が一覧に表示される。
一覧の検索・数値ソートと散布図の方法別フィルタは、それぞれの表示に適用する。記述統計では各 Prefix を
等しく扱い、Overall と未定義値を除く。少数フローの Prefix も一覧に含まれる。四分位数は線形補間、距離の
増減・同値は厳密な有理数比較による。

`--method`、`--prefix`、`--traffic-class` はダッシュボードと静的 SVG の初期対象を指定する。
省略した場合は入力順の方法、その先頭の非空 Prefix、その Prefix の最多クラスを使う。
`index.html` に度数・調整後 CDF の表示値・統計 CSV を埋め込む。共通 Overall の度数は1組だけ保持する。
静的な `class_cdf.svg`、`adjusted_cdf.svg`、`ks_change.svg` と統計 CSV も従来のファイル名で出力する。

描画時に、bundle のハッシュ・共通 Overall・全 Prefix のクラス別件数と度数、厳密な KS と最大差位置を照合する。
調整後 CDF は Python の正確な整数質量から描画用に正規化し、すべての support を保持する。
`summary.json` に初期対象、出力ハッシュ、検証結果と入力 bundle の `selection_reuse` を保存する。
CAIDA でも実際の Phase 2 bundle のパス（旧例では4つ）を `--input` に指定して描画できる。

### 同一通信クラス内のデータセット間比較

`compare-class` は、保存済み Phase 2 の集計 bundle から、例えば通信量基準で選定した
MAWI・CAIDA の各 Prefix と同じデータセットの Overall について、Web クラス内のフローサイズを比較する。
各入力に `summary.json`、`class_frequencies.csv`、`class_size_stats.csv`、
`composition_adjusted_ks.csv` が必要となる。最後の CSV は選定 Prefix と全クラスの合計件数の照合に使う。
入力のハッシュと件数、データセットごとの来歴、クラス定義・サービス判定規則・選定基準・分析定義の一致を
確認する。複数入力の場合はデータセット ID が互いに異なる bundle を指定する。
ポート構成のバージョン欄がない初期の Phase 2 bundle は v2 として検証し、その扱いを manifest に記録する。

以下の例は、通信量基準の保存済み bundle が研究室 PC のリポジトリの `results/` 以下にある場合を想定する。
別の場所に保管している場合は `MAWI_BUNDLE` と `CAIDA_BUNDLE` に実際のディレクトリを指定する。
パネルの順序と `--label` の対応は `--input` の順序に従う。ラベル省略時は bundle のデータセット ID を使う。

```bash
MAWI_BUNDLE=results/202604081400/traffic-class-size-agurim-ipv4-tcp-udp-v4
CAIDA_BUNDLE=results/caida-20240718-1900-15m/traffic-class-size-agurim-ipv4-tcp-udp-v4

uv run python -m mawi_global_analysis.traffic_class_size compare-class \
  --input "$MAWI_BUNDLE" --label MAWI \
  --input "$CAIDA_BUNDLE" --label CAIDA \
  --traffic-class web --output results/class-comparison-web
```

単一データセットで DNS を比較し、クラス内のフロー数が 10 件以上の Prefix に絞り、CDF の
横軸を 100 packets/flow まで表示する例。

```bash
uv run python -m mawi_global_analysis.traffic_class_size compare-class \
  --input "$MAWI_BUNDLE" --label MAWI --traffic-class dns \
  --min-class-flows 10 --x-max 100 --output results/class-comparison-dns-mawi
```

フロー数基準や上位 /24 でも、同じ選定基準で集計した bundle を指定する。
平均フローサイズの横軸は `--mean-log-x` で対数にできる。`--font` と `--font-file` は
`render` と同じフォント指定を使う。PNG は既定 300 dpi で、`--dpi` に 300 以上を指定できる。
出力先は親ディレクトリが存在する新規ディレクトリを指定する。

CDF は各対象の指定クラス内で、サイズが x パケット以下の正確な累積度数を同じ対象の指定クラス内の
総フロー数で割る。Overall と各 Prefix の CDF を右連続の階段線で個別に描き、表示範囲を指定した
場合も全度数に基づく正規化と KS 距離を使う。Phase 2 の構成比調整後 CDF は、Prefix のクラス構成比を
重みとして Overall の複数のクラス内 CDF を混合する。ここで表示する KS 距離は、同一クラス内で
Overall と各 Prefix を比較した記述的な距離で、Phase 2 のクラス別統計から取得する。
最大差位置を含む指定クラスの保存済み統計値を度数分布と照合する。Scan-like フローの追加除外は行わない。

`--min-class-flows` の既定値は 1。空クラスの Prefix は描画と Prefix 群の要約から外し、
未定義の統計値は比較 CSV で空欄にする。閾値を上げた場合に除外した非空 Prefix については、
計算済みの統計値と除外理由を比較 CSV に残す。Overall に比較対象クラスのフローが存在しない場合は停止する。
Prefix 群の四分位数は、描画対象の各 Prefix を等しい重みで扱い、順位に基づく線形補間で求める。
割合の分子・分母も記録する。KS が 0 のときの最大差位置には Phase 2 と同じく最小の観測サイズを記録する。

| 出力 | 内容 |
| --- | --- |
| `figures/web_class_cdf_comparison.{svg,png}` | 複数入力の横並び CDF。横軸・縦軸の表示範囲を共有し、各パネルに描画 Prefix 数を表示 |
| `figures/web_class_cdf_mawi.{svg,png}`、`web_class_cdf_caida.{svg,png}` | データセットごとの CDF。通常はラベルまたはデータセット ID に応じたファイル名 |
| `figures/web_class_{single_packet_ratio,ks_distance,mean_flow_size}.{svg,png}` | Prefix を各指標の降順に並べた横棒グラフ。同じ図内で横軸範囲を共有 |
| `class_comparison.csv` | 全選定 Prefix と Overall のクラス統計値、描画対象フラグ、除外理由 |
| `class_comparison_summary.csv` | データセット別の件数、Overall の統計値、描画対象 Prefix 群の指標と割合 |
| `run_manifest.json` | 入力 bundle の来歴・CSV ハッシュ、分類規則、描画設定、除外 Prefix と理由、出力ハッシュ、コードの識別情報、実行日時 |
