# Web12 の補助集計

長く観測されたフローと短時間に多くのバイトを運んだフローの分布を記述する。
タイムアウトなしの双方向フローで最初から最後のパケットまでの時間を測るため、
連続した接続や転送、実際のアプリケーションを断定できない。判定は行わず、
主指標の packet_count、選定、KS、構成比調整、キャッシュは変更しない。

## Linux PC での実行

リポジトリのルートで該当する一方を実行する。

```bash
uv run python -m mawi_global_analysis.web_flow_anatomy 202604081400
uv run python -m mawi_global_analysis.web_flow_anatomy caida-20240718-1900-15m
```

- 基準 run は両方とも `agurim-ipv4-tcp-udp-v4`。run_manifest.json の flows を読み、
  [Web12](traffic-class.md#web12) の `top24-service-port-v3-web12/<方式>/sizes/` の
  summary.json、class_size_stats.csv、composition_adjusted_ks.csv を使用する。
  方式は volume、flow_count、top24_flow、top24_packet の4つ。元の Phase 2 HTML の
  phase2-data に基づき、基準 manifest、canonical CSV、規則、Native Prefix 集合の
  SHA-256 を固定した。集合は方式別に CIDR 文字列を辞書順に並べた辞書を
  `json.dumps(sets, sort_keys=True)` で UTF-8 化してハッシュする。
- **観測区間の記録が必須**。flows.csv と同じ場所の `capture_window.json`、
  または `--capture-window /path/to/record.json` で既存の区間記録を指定する。
  リポジトリの capture_window 形式の `output_sha256` が run の input.sha256 と一致し、
  タイムゾーン付き ISO 8601 の `window_start`、`window_end` が900秒差であること。
  現行 flow_manifest.json 単体では両端を確認できない。CAIDA の全体デカプセル化で
  window が null の場合も使用不可。記録がなければ停止し、ID やフローの最小・最大時刻で補わない。
  区間 [開始, 終了) 外または時刻逆転の IPv4 フローでも停止する。
- CSV のハッシュ確認後に既定25万行ずつ読み込む（`--chunksize` で変更可）。
  保存済み Phase 2 の件数から、一時領域は Overall と重複を除いた各 CIDR の
  延べフロー数 × 33 bytes。MAWI 約1.95 GiB、CAIDA 約8.24 GiB。
  results 側で各4、12 GiB 以上の空きを推奨。分位点計算時のメモリは最大の
  1集団・1クラスの件数に依存する。既存の KS・通信構成の実行時間から SSD 環境で
  MAWI 15〜45分、CAIDA 1〜3時間を見込む。いずれもこの集計の実測値ではない。

## 定義と出力

Overall は全 IPv4 TCP/UDP。Native は src_ip または dst_ip が CIDR 内なら1回。
異なる CIDR は個別に数える。既存の service-port-v3 と traffic-classes.yaml を使い、
全12クラスのフロー・パケット・フレームバイト総数を Web12 と照合する。
不一致時は公開せず、既存の出力先も上書きしない。

`results/<dataset ID>/web-flow-anatomy-v1/` に次の3ファイルを出す。

- `summary.csv` の識別列は scope、method、prefix、class、subset。
  overall は method と prefix が空欄で共通の1組。prefix は方式別。
  all は全件、ge2 は packet_count ≥ 2。空クラスも出し、分母ゼロは空欄。
  n_flows、n_packets、n_bytes は件数・合計。n_duration_zero と n_duration_positive は
  それぞれ0秒と正の秒数の件数。
  packet_count、byte_count（元フレーム長合計）、duration（end_time − start_time、秒）、
  bytes_per_packet、packets_per_second（正の秒数のみ）、src_byte_share
  （bytes_from_src / byte_count、初観測方向）の各列に
  _q1、_median、_q3、_p90、_p99 を付ける。全件の昇順でゼロ始まりの順位 (n−1)p を線形補間する。
  spanning は開始後10秒以内に始まり終了前10秒以降に終わるもの、long は840秒以上。
  どちらも境界を含み、重複し得る。各 _flow_share、_packet_share、_byte_share は
  行の件数・パケット数・バイト数をそれぞれ分母とした割合。
- `joint_packets_duration.csv` は web の両 subset について同じ識別列と
  packet_bin、duration_bin、n_flows。0件のセルも含む。packet_bin は2の累乗、
  duration_bin は秒。各値は下端を含み次の下端を含まない。最終ビンは上限なし。
  0秒は zero に独立させ、下端0のビンは正の時間だけを含む。
- `summary.json` は入力・出力・規則・Prefix 集合のハッシュ、観測区間、
  [固定した暫定しきい値とビン](../../configs/web-flow-anatomy-v1.yaml)、コード識別情報、
  照合結果とクラス別件数を記録する。
