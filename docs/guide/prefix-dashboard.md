# MAWI Prefix Flow Length Dashboard

保存済みのflow-lengthキャッシュから、単体で開けるHTMLを生成します。
閲覧時はPython・インターネット・ローカルサーバを必要としません。
HTML生成は保存値の読み取りだけを行い、Scan判定やフロー定義を変更しません。
IP数はフロー長の初回集計時に保存され、外部のIP集計CSVなしで自動的に埋め込まれます。

## 研究室PCで生成する

リポジトリのrootから実行してください。Python 3.12と既存依存だけを使用します。
生成対象は既存の `scan_source_driven_removal` 設定に一致する成功済みrunです。

```bash
uv sync --locked
PYTHONPATH=src uv run python scripts/export_prefix_dashboard.py \
  --root /home/s-sakai/mawi-global-analysis \
  --dataset 202604081400 \
  --run scan_source_driven_removal \
  --cache-dir /home/s-sakai/mawi-global-analysis/results/flow_length_exact_cache/202604081400/scan_source_driven_removal \
  --output /home/s-sakai/mawi-global-analysis/reports/prefix-dashboard-202604081400.html \
  --notes examples/prefix_notes.json
```

`--notes` は省略可能です。`--output` はまだ存在しない `.html` ファイルを指定します。
既存ファイル、入力成果物、キャッシュは上書きしません。キャッシュ内への出力も拒否します。

`--cache-dir` は `analyze_run(..., exact_cache_dir=...)` に指定したものと同じ**キャッシュ基底ディレクトリ**です。
その下のハッシュ名ディレクトリや `exact_counts.sqlite` 自体ではありません。
`load_cached_run()` を通じてmanifestと成果物の識別情報・キャッシュのハッシュを照合します。
元CSVの存在・ヘッダー等も検査するので、キャッシュだけをMacへコピーして生成する用途には使えません。
manifestに記録された元成果物の参照が有効な研究室PCで生成してください。

このコマンドはPCAP解析・フロー生成・Scan再判定・再集計を行いません。
キャッシュがない、入力が更新された、キャッシュが壊れた、表の整合性が崩れた場合は理由を表示して停止します。
自動的にキャッシュを作成・修復する動作はありません。必要な場合は別途 `analyze_run(..., exact_cache_dir=...)`（下の例）で
既存CSVからキャッシュを準備してから、生成コマンドを再実行してください。
高速な入力照合は既存APIと同じpath/size/mtime方式であり、意図的にmetadataを維持した内容置換を証明するものではありません。

## Macへコピーして開く

生成されたHTMLだけをコピーします。転送元・ホスト名は実際の環境に合わせてください。
Macのターミナルでの例：

```bash
scp user@lab-pc:/home/s-sakai/mawi-global-analysis/reports/prefix-dashboard-202604081400.html ~/Downloads/
open ~/Downloads/prefix-dashboard-202604081400.html
```

Finderからダブルクリックしても開けます。画像・データ・CSS・JavaScriptはすべて埋め込み済みです。
JavaScriptを有効にした現在のSafari・Chromeなどで利用してください。閲覧操作はファイルへ保存されません。
HTMLには分布・統計値・メモが含まれるため、共有対象に合った内容で生成してください。

## 画面の使い方

- 一覧のRaw / removed / retained切替で、すべてのカードの小図・統計値が切り替わります。
- 小図は共通ビン・symlog軸です。縦軸上限・目盛りは選定プレフィックス間で共通、参照用集計は2対象間で別に共通です（どちらも3群共通）。表示された数値も参照してください。
- プレフィックス名またはメモで検索し、現在の群のフロー数・中央値・除外率で並べ替えできます。未定義値は末尾に表示します。
- ホバーまたはキーボードフォーカスで要約、クリックで詳細を固定表示します。検索や並べ替えで選択中の詳細は変わりません。
- `selected_union` と `overall_ipv4` は参照用集計として別枠に表示します。unionは保存済みの重複排除結果を使用し、個別値の合計から再構築しません。
- 詳細はRaw・removed・retainedの3群を常に表示します。左はsymlog(linthresh=1)の度数、右は各群の全フロー数を分母とする0〜100%の割合です。「グラフを拡大」で読みやすく表示できます。
- removedはBroad Scan-likeの除外対象、retainedは除外後に残ったフローです。除外率はremoved / Rawです。
- 0件群の率・分位点は「—」。Raw = removed + retainedを対象全体と各ビンで検査します。
- 共通ビンは既存 `bin_edges` を使います。幅の異なる区間を等間隔に並べたカテゴリであり、確率密度ではありません。

## 考察メモ

[サンプル](../../examples/prefix_notes.json)をコピーして編集します。
キーは `notes → dataset_id → run_name → prefix` です。他のdatasetやrunのメモは混ざりません。
選択scope内の値は文字列のみで、使える項目は次の3つです。

```json
{
  "schema_version": 1,
  "notes": {
    "202604081400": {
      "scan_source_driven_removal": {
        "157.53.116.16/28": {
          "observation": "実際に確認した観測事実を記入",
          "interpretation": "その事実に基づく仮説を記入",
          "next_check": "仮説を確認する追加調査を記入"
        }
      }
    }
  }
}
```

上記は書式の例であり、実データについての結論ではありません。
メモ省略・対象の記載なし・空文字は「未記入」と表示します。不正なJSONや文字列以外の値は診断して停止します。
メモはHTMLやMarkdownとして実行せず、文字列として安全に表示します。自動的な攻撃・正常判定は行いません。

## 合成データで動作確認する

以下は明示的に合成runとキャッシュを新しい一時フォルダへ作成する準備コードです。
**HTML生成処理自身は、この準備や再集計を実行しません。** 実MAWIデータの再現・検証にはなりません。

```bash
PYTHONPATH=src uv run python - <<'PY'
from pathlib import Path
import tempfile
from mawi_global_analysis.flow_length import make_demo_run, analyze_run
from mawi_global_analysis.prefix_dashboard import export_dashboard
root = Path(tempfile.mkdtemp(prefix='mawi-dashboard-demo-'))
dataset, run = make_demo_run(root)
cache = root / 'cache'
analyze_run(root, dataset, run, exact_cache_dir=cache)
output = export_dashboard(root, dataset, run, cache, root / 'dashboard.html',
                          notes=Path('examples/prefix_notes.json'))
print(output)
PY
```

合成runではヘッダーと比較図に `SYNTHETIC DEMO` と表示します。
保存済みrunのHTMLにも「実データの再検証は未実施」と表示します。

## 検証・制約

```bash
PYTHONPATH=src uv run pytest -q tests/test_prefix_dashboard.py
PYTHONPATH=src uv run pytest -q
```

新規テストは合成キャッシュによる生成・入力不変性、対象全体/各ビンの整合性、35プレフィックス、
空群、全対象の比較図、メモscopeとエスケープ、キャッシュ欠落・破損・変更、CLIと上書き拒否を確認します。
ブラウザ操作・ネットワーク遮断下の検証結果はPRの検証記録を参照してください。

全選定対象を扱いますが、画像数とHTMLサイズ・生成時間は対象数に比例します。
Matplotlib図は静止画像です。棒ごとの数値ホバー・ビン変更・再分類は行いません。
30件規模の閲覧を目的とし、非常に多数の対象に対する性能保証はありません。

## ブラウザでメモを編集・保存する（Phase 1）

詳細の「観測事実」「考察・仮説」「追加調査事項」を直接編集できます。参照用集計も
同様に編集でき、プレフィックス切替・検索・並べ替え・群切替でも入力は保持されます。
編集すると「未保存の変更あり」を表示し、離脱時はブラウザが対応する範囲で警告します。
再読み込みや終了を越える自動保存はありません。

「メモをJSONに保存」で全対象を `prefix_notes_<dataset_id>.json` にダウンロードします。
保存済み表示はダウンロード開始を意味します。実際の保存完了はブラウザで確認してください。
既存HTMLは変更されません。同名ファイルの扱いはブラウザの保存設定に従います。
復元は「JSONからメモを読み込む」でファイルを選び、内容が異なる場合に上書きを確認します。
検証失敗・キャンセル時は現在の編集内容を保持します。

ブラウザ保存形式は以下です。上のCLI `--notes` 用の階層形式とは異なり、相互にそのまま
読み込むことはできません。全プレフィックスと参照用集計について3項目が必要です。

```json
{"schema_version":1,"dataset_id":"202604081400","run_name":"scan_source_driven_removal","notes":{"157.53.116.16/28":{"observation":"観測","interpretation":"仮説","next_check":"追加調査"}}}
```

この例は1対象のみの省略例です。実際には画面の保存ボタンで全対象を出力してください。
バージョン・dataset・run・対象名・項目・文字列型を検証します。上限はJSON全体5 MiB、
各項目10,000 UTF-16コード単位（絵文字などは2単位）で、保存・読み込みに共通です。
生成時の既存メモが上限を超える場合も、短くするまでブラウザ保存を拒否します。
メモはプレーンテキストで扱い、外部通信は行いません。メモ付きHTMLの保存方法は次節を参照してください。

ブラウザJavaScriptの動作テストにはNode.jsも必要です。
`PYTHONPATH=src uv run pytest -q tests/test_prefix_dashboard_notes.py` で、埋め込まれた
JavaScriptをDOM代替環境で実行します（実ブラウザでのダウンロード完了検証とは異なります）。

## メモ付きHTMLを保存する（Phase 2）

「メモ付きHTMLを保存」で全プレフィックスと参照集計の最新メモを含む
`prefix-dashboard-<dataset_id>-noted.html` を新規ダウンロードします。元ファイルは
自動的に上書きされません。保存済み表示はダウンロード開始を意味します。
保存完了やキャンセルは検知できないため、ブラウザで保存を確認してください。

保存したHTMLをSafariやChromeで開くとメモが復元され、引き続き編集・JSON保存・
JSON読み込み・HTML再保存ができます。他のMacでもサーバなしで単体動作します。
JSONはメモだけを含み元の解析HTMLが必要ですが、HTMLは解析データやグラフも
含みます。共有時には解析データと考察文が含まれることを確認してください。

## セキュリティと共有上の注意（Phase 3）

生成時にアプリ本体のJavaScript全文（改行を含むUTF-8）のSHA-256を計算し、
CSPの `script-src` に登録します。任意のインラインスクリプトや外部スクリプト、
動的コード評価は許可しません。HTML再保存でもアプリ本文とCSPをそのまま保持します。
CSSのインライン指定とdata形式のグラフ画像は従来どおり許可し、通信は
`connect-src 'none'` で禁止します。生成後にJavaScriptを手動変更するとハッシュが
合わなくなり、実行できません。変更後はCLIで新しく生成してください。

JSON読込はschema・dataset/run・全対象・必須項目・文字列型・各項目長・全体サイズを
検証し、16階層を超えるJSON、不正なUnicodeサロゲート、危険なプロパティ名を拒否します。
ファイル読込失敗や検証失敗、上書きキャンセル時には編集内容を維持します。
メモはHTMLとして解釈せず、保存時はscript終了タグも無害なUnicodeエスケープにします。

HTMLは暗号化されておらず、埋め込まれた全対象の解析データ・画像・メモはソースから
読み取れます。共有前に機密情報がないか確認してください。オフライン利用できますが、
CSPは配布ファイルそのものの改ざんを防ぐ電子署名ではありません。信頼できる経路で共有してください。

保存ボタンはダウンロード開始を示し、保存完了やキャンセルを確実には検知できません。
離脱警告もブラウザ仕様に依存します。保存済みファイルを実際に開いて確認してください。
自動保存はなく、未保存の編集は終了・再読込で失われます。

Phase 3では合成データを一時的なローカルHTTPサーバで開き、Chrome
156.0.8078.48で特殊文字の入力、対象・群の切替、JSON保存・読込、HTML保存・
再表示・再編集・再保存を確認しました。コンソールの警告・エラーはありませんでした。
生成HTMLと再保存HTMLのアプリソース・CSPハッシュ・解析データ一致も確認済みです。
さらにHTML再保存後の初期状態・追加調査メモの復元、グラフ拡大、検索・中央値による
並べ替えと順序切替を確認しました。一時サーバを停止し、Chromeをオフライン状態に
切り替えた後も、読み込み済みページで考察の編集とHTMLダウンロードが成功しました。
Safariと `file://` からの直接オープンは実ブラウザでは未確認です。読み込み済みページの
オフライン編集・保存と、オフラインでのファイル直接オープンは区別してください。

## IP数を初回集計から保存する

`analyze_run(..., exact_cache_dir=...)` が、フロー数・中央値・p95と一緒に
`unique_endpoint_ips` と `unique_sender_ips` を集計し、既存の
`flow_length_summary.csv`（キャッシュ内部の統計表）に保存します。
通常のHTML生成コマンドだけでこの2列を自動的に読み込むため、追加の
`prefix_host_summary.csv` や `--host-summary` は不要です。HTMLだけをコピーして閲覧できます。
`flows.csv`・ラベル・membership等の元run成果物とは役割が異なります。

- 観測ユニークIP数：その群のフローで、対象範囲内のsrcまたはdstとして現れたdistinct IPv4 IP数。
- 送信観測IP数：上記IPのうち、その端点側のパケットを1件以上観測したdistinct数。
  canonical srcだけを送信観測とせず、`packets_from_src > 0` と `packets_from_dst > 0` を使います。
  両カウンターの非負整数性と合計=`packet_count`を検査します。
- 個別native prefixでは両端をそれぞれ範囲検査します。外部通信相手は数えません。
  観測されたnetwork/broadcastアドレスは機械的に除外しません。
- `selected_union` は全選定native prefixの和集合**内の端点**をdistinctにします。
  選定フローの外部通信相手や個別prefix値の合算ではありません。
- `overall_ipv4` は全IPv4フローの端点をdistinctにします。IPv6端点は含めません。
- removed/retained両群に同じIPが現れ得ます。Rawは集合和でありdistinct数の加算ではありません。
  空群のIP数は正確な0、未集計は「未集計」です。実機数・正常性・役割の判定には使いません。

定義ID `ipv4-prefix-endpoints-observed-senders-v1` を集計結果・HTML・キャッシュに記録します。
この定義IDは `flow-length-exact-v2` キャッシュの識別情報に含まれ、run manifest SHA、
flow manifest、元成果物のpath/size/mtimeとも対応づけられます。
高速照合の限界と元データの存在確認は前述のとおりです。新規の元CSV本文SHAをすべて記録したと
いう意味ではありません。定義を変える際は定義IDも更新し、旧キャッシュを使い回しません。

### 旧キャッシュがある場合の一度だけの追加集計

`flow-length-exact-v1` は読み取り互換を保ち、HTMLではIP数を「未集計」と表示します。
HTML生成は勝手に全フローを読み直したり、旧キャッシュを書き換えたりしません。
`analyze_run()` を既存の設定で一度再実行すると、保存済みフローCSVからIP数も集計して、
同じキャッシュ基底内の別のハッシュ名フォルダーにv2を保存します。PCAP再解析・Scan再判定は不要です。
以後はv2の保存値を再利用し、IP集計のための元フロー全行走査はしません。

準備する場合の例です（Notebook 06は削除済み）。`/absolute/path/exact-cache-base` とscratchは
**以前のキャッシュ作成時に指定した実パス**へ置き換えてください。以下のブロック全体をシェルに貼り付けます。

```bash
PYTHONPATH=src uv run --no-sync python - <<'PY'
from pathlib import Path
from mawi_global_analysis.flow_length import analyze_run

result = analyze_run(
    Path('/home/s-sakai/mawi-global-analysis'),
    '202604081400', 'scan_source_driven_removal',
    exact_cache_dir=Path('/absolute/path/exact-cache-base'),
    scratch_dir=Path('/absolute/path/existing-scratch'),
)
print(result.summary[['prefix', 'group', 'flow_count', 'unique_endpoint_ips', 'unique_sender_ips']])
print('cache:', result.exact_counts_path.parent)
PY
```

この準備後、上の通常のHTML生成コマンドで `--cache-dir` に同じ**基底ディレクトリ**を
指定し、新しいHTML名へ出力します。初回はIP distinct用のSQLite処理・一時ディスクも必要です。
実MAWIデータでの所要時間・最大使用量は未計測です。

## 互換機能：既存CSVのIP数を表示する

任意の `prefix_host_summary.csv` を付けると、詳細のRaw/removed/retained比較表に
「観測ユニークIP数」「送信観測IP数」を表示できます。値はCSVの
`unique_endpoint_ips` と `unique_sender_ips` をそのまま表示します。
実機の台数・活動性・通信の役割を判定する値として再解釈しません。
これらの数え方の定義はCSV作成元を確認してください。参照用集計
（selected_union / overall_ipv4）はCSVの対象外で、保存値がなければ「未集計」と表示します。
初回集計に由来する保存値がある場合は、その参照集計値を保持します。
CSVと既に保存されたIP数が矛盾したら、上書きや混合をせず出力前に停止します。
CSVから旧HTMLを補完しても、保存フローから再集計した定義IDを勝手に付与しません。

通常のHTML生成に `--host-summary /path/to/prefix_host_summary.csv` を追加できます。
既存の信頼できる解析HTMLに添付する場合は、再解析せず次を実行します。

```bash
PYTHONPATH=src uv run python scripts/enrich_prefix_dashboard.py \
  --input /path/to/prefix-dashboard.html \
  --host-summary /path/to/prefix_host_summary.csv \
  --output /path/to/prefix-dashboard-hosts.html
```

入力HTMLの埋め込みJSONだけを読み、リポジトリの最新テンプレートで新規HTMLを
生成します。入力HTMLのスクリプトは実行しません。元のメモ・統計・グラフデータは
保持しますが、旧HTMLの画面レイアウトや独自のスクリプトはコピーしません。
既存出力ファイルは上書きしません。

CSVには `prefix,group,flow_count,unique_endpoint_ips,unique_sender_ips,run_manifest_sha256`
の6列と、全選定プレフィックスについて3群すべての行が必要です。
manifestの完全一致と群別flow_countの一致を確認し、未知の対象・群、重複・欠落行、
負数・小数・JavaScriptで正確に扱えない大整数を拒否します。dataset/runを別途推測せず、
埋め込みmanifestとの対応を検証します。このチェックはIP数自体の再集計検証ではありません。

添付済みIP数は単体HTML内に保持され、「メモ付きHTMLを保存」後も残ります。
JSONメモ保存は従来どおりメモのみを対象とし、IP数は含めません。

一覧の「詳細を閉じる」で右側の詳細を隠し、一覧グラフを画面幅いっぱいに表示できます。
「詳細を表示」で現在選択中の対象の詳細を再表示します。閉じている間も対象選択・
検索・並べ替え・群切替やメモを保持します。保存したHTMLは通常の詳細表示で開きます。

一覧サムネイルの縦軸はsymlog（linthresh=1）を維持し、全選定プレフィックス・3群で
同じ上限と目盛りに揃えます。参照用集計は2対象・3群の中で別の共通軸を使います。
小さい分布の棒が低く見える場合も、同じ軸での比較を優先しています。詳細の比較図は
変更しません。通常のHTML生成時に共通軸のサムネイルを作成します。既存HTMLの小図は
静止画像のため、以前の自動調整軸を変更するには画像を再生成する必要があります。

CSVを添付するだけの既存HTML更新では、小図を再生成せず既存の軸を保持します。
