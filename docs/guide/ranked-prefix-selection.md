# フロー数・パケット数・バイト数上位 /24 の選定

比較するのは通信量基準（`volume`）、Canonical Two-stage Aguri のフロー数基準
（`flow_count`）、フロー数上位 /24（`top24_flow`）、パケット数上位 /24（`top24_packet`）、バイト数上位 /24（`top24_byte`）。
上位 /24 の3方式はMAWI・CAIDAで同じ実装と条件を使う。

## 母集団・集計・順位

保存済み `flows-v4` のうち IPv4 TCP/UDP の双方向5タプルを使う。両端点から実際に観測した
全 /24 を候補にする。通信量の下限、scan-like 除外、他の方式と重複した Prefix の除外は適用しない。
各フローの件数、`packet_count`、`byte_count` を `src_ip OR dst_ip` で集計する。
両端点が同じ /24 ならその /24 に1件、異なる /24 ならそれぞれに1件を計上する。

フロー数・総パケット数・総バイト数の降順をそれぞれ求め、同値の場合はIPv4ネットワークアドレスの
数値昇順で決める。各上位30件を選定し、30件未満であれば停止する。順位は整数演算で
決まり、入力の行順やチャンクサイズによらない。membership CSVの行順は入力に従う。

バイト数は双方向合計の `byte_count = frame_byte_count`（元Ethernetフレーム長、PCAP orig_len）を使う。
`--mode both` は flow・packet、`--mode all` はさらに byte を選定する。同じSQLite母集団を使い、
次のCSV走査で各方式のmembershipを生成する。一括時の出力名は `--flow-run`、`--packet-run`、
all のみ `--byte-run` で変更できる。既存2方式を残して追加する場合は byte 単独で実行する。
SQLiteにはフローIDと双方向5タプルの一意性検証用の索引も置く。チャンク内で /24 ごとの
寄与をまとめ、符号付き64ビットを超える総和も十進整数文字列とPython整数で保持する。
SQLiteと一時出力は対象データセットの `results/` 配下に置く。公開前に独立に再構築して
照合するため、初回生成と再構築で各1回ずつ母集団とmembershipを走査する。入力の行数確認・
ハッシュ照合にも読み取り時間を要する。ディスク容量には一意性索引と、各方式の検証中の
membership複製を含める。SQLite母集団の永続キャッシュは作らない。

## 成果物と検証

| ファイル | 内容 |
| --- | --- |
| `prefixes.csv` | 選定順位順のnative /24 30件と、観測フロー数・パケット数・元Ethernetフレームのバイト数 |
| `flow_prefix_membership.csv` | native、normalized_24 の両スコープの所属辺。フローIDと `src_match`、`dst_match` を保持 |
| `selection_population.csv` | 母集団全体をネットワークアドレス数値昇順で出力。3集計値とrun自身の選定フラグ・順位、flow・packetの上位30件の順位を記録。byte runのみ末尾に `byte_selection_rank` を追加。各方式で圏外ならその順位欄は空欄 |
| `selection_config.yaml` | 選定基準・件数・対象範囲、所属条件・順位付け・タイブレーク |
| `run_manifest.json` | `ranked-prefix-selection-run-v1`、アルゴリズム `ipv4-24-exact-count-rank-v1`。設定、入力来歴、母集団・選定・各成果物・実装のSHA-256、行数、Git commit |

アドレス集合のハッシュは `ranked24-addresses-v1` とNUL、数値昇順の4バイトアドレス列から
計算する。集計ハッシュは `ranked24-totals-v1` とNUL、数値昇順の十進数
`address,flows,packets,bytes` のLF区切り行から計算する。選定ハッシュはアルゴリズムID、
NUL、方式、NUL、順位順の4バイトアドレス列から計算する。

`audit-inputs` は隣接する `flow_manifest.json`、フロー定義、タイムアウトなしの設定、
キャッシュ指紋、CSVのヘッダー・行数・SHA-256を確認する。上流manifestの `flows_sha256` がある場合は照合する。
PCAPのSHA-256はフローmanifestの記録を引き継ぐ。CAIDAの場合はcanonical生成に使用した
MPLSデカプセル化済みPCAPがこのハッシュの対象となる。変換前PCAPの来歴は保存済みの
デカプセル化manifestにある。選定時にPCAP本体を読む処理はない。

各runは独立して公開し、成果物の照合後に成功manifestを最後に置く。既存runの上書きは行わない。
後続runの公開時だけ競合やI/Oエラーが発生した場合は、公開済みの1本目を残す。
`verify` は母集団・順位・両スコープの所属辺を入力から再構築し、選定 /24 の3集計値が
membership由来の値と一致すること、成果物の内容・行数・ハッシュと実装ハッシュを確認する。
最大3本の異なるmodeのmanifestを同時に渡せるのは、データセットと検証済み入力来歴が一致する場合。

## MAWIとCAIDAの本番実行

**現行の5方式は [Web12](traffic-class.md#web12) の `--with-byte` を使う。**
選定だけ先に実行する場合は下のPC別変数を設定して次を実行する。

```bash
uv run python -m mawi_global_analysis.ranked_prefix_selection run \
  --root "$PWD" --dataset "$DATASET" --flows "$FLOWS" --mode byte --run top24-byte-n30 --chunksize 100000 --json
uv run python -m mawi_global_analysis.ranked_prefix_selection verify \
  "results/$DATASET/top24-byte-n30/run_manifest.json" --json
```

旧実装のrunを単独で再構築検証するには生成時の実装が必要。実装ハッシュが違えば停止する。
保存済みKSとWeb12集計の照合は別の検証であり、旧runの再構築成功を意味しない。

### 旧4方式の実行履歴

以下は13クラスで上位 /24 を初めて追加したときの手順。旧表を指定し、同じ表の既存2方式と組み合わせる。

両PCともリポジトリルートで、該当する変数ブロックを設定してから共通コマンドを Bash で実行する。
以下のパスは保存済みの本番KSと Service Port v3 の出力来歴に対応する。保存先が異なる環境では
`FLOWS` と既存bundleのディレクトリを実際の保存先に合わせる。既存の2方式には、同じ
canonical run・Service Port v3・クラス表の集計済みbundleを使う。既存bundleの `summary.json`
とCSV・関連ファイルを揃える。保存済みの図やHTMLだけでは集計bundleの代わりにならない。

### MAWI PC

```bash
DATASET=202604081400
FLOWS="$PWD/data/$DATASET/processed/flows/tcp-udp-no-timeout-1447f0f933/flows.csv"
FLOW_SELECTION=canonical-2stage-flow-t1-h0-v4
```

### CAIDA PC

```bash
DATASET=caida-20240718-1900-15m
FLOWS="$PWD/data/$DATASET/processed/flows/tcp-udp-no-timeout-9a97c9c609/flows.csv"
FLOW_SELECTION=canonical-2stage-flow-t1-h0
```

### 両PCで実行する共通コマンド

```bash
(
  set -e
  R="results/$DATASET"
  BASE=agurim-ipv4-tcp-udp-v4
  VOLUME_V3="$R/service-port-v3"
  FLOW_V3="$VOLUME_V3/resume.BxtMx6"
  OUT="$R/top24-service-port-v3"
  RULE=configs/traffic-classes-web13.yaml
  FONT_ARGS=()
  if [[ -f "$HOME/fonts/HaranoAjiGothic-Regular.otf" ]]; then
    FONT_ARGS=(--font-file "$HOME/fonts/HaranoAjiGothic-Regular.otf")
  fi
  IANA=data/iana/service-names-port-numbers-2026-12-10.csv
  IANA_ARGS=()
  if [[ -f "$IANA" ]]; then IANA_ARGS=(--iana-registry "$IANA"); fi

  # 保存済みの既存2方式の参照先を確認する。フォルダ名が違う場合は上の変数を調整する。
  for bundle in \
    "$R/flow-size-ks-$BASE" "$R/flow-size-ks-$FLOW_SELECTION" \
    "$VOLUME_V3/port-composition-$BASE" "$FLOW_V3/port-composition-$FLOW_SELECTION" \
    "$VOLUME_V3/C-traffic-class-$BASE" "$FLOW_V3/C-traffic-class-$FLOW_SELECTION" \
    "$VOLUME_V3/C-traffic-class-size-$BASE" "$FLOW_V3/C-traffic-class-size-$FLOW_SELECTION"; do
    test -r "$bundle/summary.json" || { printf 'Missing bundle: %s\n' "$bundle" >&2; exit 1; }
  done

  # 1. 保存済みcanonical入力を監査
  uv run python -m mawi_global_analysis.ranked_prefix_selection audit-inputs \
    --root "$PWD" --dataset "$DATASET" --flows "$FLOWS" --json

  # 2. 両方式を一括で選定、3. 検証も一括で実行
  uv run python -m mawi_global_analysis.ranked_prefix_selection run \
    --root "$PWD" --dataset "$DATASET" --flows "$FLOWS" --mode both --chunksize 100000
  uv run python -m mawi_global_analysis.ranked_prefix_selection verify \
    "$R/top24-flow-n30/run_manifest.json" "$R/top24-packet-n30/run_manifest.json" --json

  mkdir "$OUT"
  class_inputs=(
    --input "$VOLUME_V3/C-traffic-class-$BASE" --composition "$VOLUME_V3/port-composition-$BASE"
    --input "$FLOW_V3/C-traffic-class-$FLOW_SELECTION" --composition "$FLOW_V3/port-composition-$FLOW_SELECTION"
  )
  size_inputs=(
    --input "$VOLUME_V3/C-traffic-class-size-$BASE"
    --input "$FLOW_V3/C-traffic-class-size-$FLOW_SELECTION"
  )
  for mode in flow packet; do
    run="top24-$mode-n30"
    ks="$R/flow-size-ks-$run"
    comp="$OUT/port-composition-$run"
    classified="$OUT/C-traffic-class-$run"
    sizes="$OUT/C-traffic-class-size-$run"

    # 4. KSの集計・全30件の作図。新規2方式で同じOverallを使う。
    uv run python -m mawi_global_analysis.flow_size_ks aggregate \
      --root "$PWD" --dataset "$DATASET" --run "$BASE" --selection-run "$run" --output "$ks"
    uv run python -m mawi_global_analysis.flow_size_ks render --input "$ks" "${FONT_ARGS[@]}"

    # 5. Service Port v3、6. Phase 1、7. Phase 2
    uv run python -m mawi_global_analysis.port_composition aggregate \
      --root "$PWD" --dataset "$DATASET" --ks-bundle "$ks" --selection-method "top24_$mode" \
      --class-rule "$RULE" --output "$comp"
    uv run python -m mawi_global_analysis.traffic_class classify \
      --composition "$comp" --ks-bundle "$ks" --output "$classified"
    uv run python -m mawi_global_analysis.traffic_class_size aggregate \
      --root "$PWD" --ks-bundle "$ks" --composition "$comp" --traffic-class "$classified" --output "$sizes"
    class_inputs+=(--input "$classified" --composition "$comp")
    size_inputs+=(--input "$sizes")
  done

  # 8. 保存済み2方式と新規2方式で2つの統合ダッシュボードを生成
  uv run python -m mawi_global_analysis.traffic_class render \
    "${class_inputs[@]}" "${FONT_ARGS[@]}" "${IANA_ARGS[@]}" --output "$OUT/figures"
  uv run python -m mawi_global_analysis.traffic_class_size render \
    "${size_inputs[@]}" "${FONT_ARGS[@]}" --traffic-class web --output "$OUT/size-report"

  # 9. ダッシュボードの方式・入力来歴とファイルのSHA-256を確認
  uv run python - "$OUT" <<'PY'
import json
from pathlib import Path
import sys

from mawi_global_analysis.hashing import sha256_file

root = Path(sys.argv[1])
methods = {"volume", "flow_count", "top24_flow", "top24_packet"}
for folder, filename in ((root / "figures", "figures.json"), (root / "size-report", "summary.json")):
    manifest = json.loads((folder / filename).read_text())
    inputs = manifest["inputs"]
    if isinstance(inputs, dict):
        actual = set(inputs)
        entries = inputs.values()
    else:
        actual = {entry["selection_method"] for entry in inputs}
        entries = inputs
    if actual != methods:
        raise SystemExit(f"Invalid selection methods in {folder}: {actual}")
    for entry in entries:
        path = Path(entry["path"]) / "summary.json"
        if sha256_file(path) != entry["summary_sha256"]:
            raise SystemExit(f"Bundle SHA-256 mismatch: {path}")
    for name, entry in manifest["files"].items():
        if sha256_file(folder / name) != entry["sha256"]:
            raise SystemExit(f"Artifact SHA-256 mismatch: {folder / name}")
    print(f"Verified {folder}")
PY
)
```

Phase 1 は `figures/dashboard.html`、Phase 2 は `size-report/index.html` で開く。
Phase 1の描画時にクラス・ポート構成bundleの対応関係と共通Overallを照合する。
Phase 2の描画時にファイル・来歴・CDF・KS値を再照合する。別PC間でクラス別に比較する場合は、
同じ方式のPhase 2 bundleを比較PCに揃え、`traffic_class_size compare-class` を使う。
[通信クラスガイド](traffic-class.md#同一通信クラス内のデータセット間比較)

一方の選定だけを生成する場合は `run --mode flow --run top24-flow-n30` または
`run --mode packet --run top24-packet-n30` を使う。`--root`、`--dataset`、`--flows` は上記と同じ。
一括実行で名前を指定する場合は `--flow-run`、`--packet-run` を使う。過去のRandom成果物の
検証には、その成果物に対応する旧Gitコミットの実装を使う。

## プロトコル構成集計への引き渡し

`mawi-protocol-analysis` には `prefixes.csv` と `run_manifest.json` を渡し、
`--expected-prefix-count 30` を指定する。連携先は入力キャプチャまたはgzip展開後の
SHA-256を比較し、native /24 で全IPv4プロトコルを集計する。現行の連携先CLIの観測窓は
MAWI固定なので、CAIDAでのプロトコル構成集計には観測窓への対応が別途必要となる。
