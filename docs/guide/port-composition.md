# Prefixごとの通信構成（プロトコル・サービスポート）

[フローサイズKS](flow-size-ks.md) で求めた各PrefixのKS値 D が、そのPrefixの主な通信の種類
（プロトコル・ポート）で説明できるかを調べるための集計。今回は集計だけを行う。
分類（Web・DNS・VPNなど）と描画は、この出力を入力にして別に作る。

## 研究上の定義

| 項目 | 定義 |
| --- | --- |
| フロー・Overall・Prefixの所属 | フローサイズKSと**同一**（canonical双方向IPv4 TCP/UDPフロー、native Prefix、`src_ip OR dst_ip`）。KSの集計関数 `flow_size_ks.analysis.analyze_run` を同じ読込で呼び、同じ検証（manifest・キャッシュ指紋・保存済みnative辺との照合・`--selection-run`）を通す |
| パケット数・バイト数 | canonical `packet_count`、`byte_count`（`flows-v4`：PCAPの `orig_len` の合計） |
| 両端が同じPrefix | KSと同じく1回だけ数える。`prefix_role=internal` |
| 両端が別々の選定Prefix | それぞれのPrefixで1回ずつ数える（KSと同じ） |
| サービスポート | 下の規則でフローの2つのポートから1つ選ぶ。向き（src/dst）には依存しない。クラスのみが決まった場合と判定不能の場合は空欄 |
| `prefix_role` | `internal`（両端がPrefix内）→ `symmetric`（両ポートが同じ）→ `undetermined`（サービスポートが判定不能）→ `server`（Prefix側のポートがサービスポート）→ `client` の順に判定。Overallは空 |
| TCPのSYN | 素のSYN（SYN=1, ACK=0）を観測したフローの `initial_syn_receiver_*` を判定と補助列に使う。canonicalのsrc/dstを役割とみなさない |

### 改善規則（`port-composition-v3`）

`aggregate` に `--class-rule configs/traffic-classes.yaml` を渡す。判定順序は
`equal` → `syn_receiver` → `preferred` → `tier` → `class_match` →
`same_class` → `undetermined`。等しいポートをまず採用し、次に素のTCP SYNの受信側を採用する。
優先判定は両端が1024以上で、使用中の表で片方だけが当該プロトコルの名前付きクラスに直接一致する場合に適用する。
階層で決まらなければ、Well-knownを含む表全体で片方のみの直接一致を探す。
両端が同じ名前付きクラスに一致した場合は `class_only` にクラス名を記録し、
`service_port` を空欄にする。Prefix内の両端は `internal`、片端だけの所属は `undetermined`。
空欄の行はポートランキングのキーに含めず、すべての構成比の分母に含める。

規則と表の全文・SHA-256、プロトコル別の優先ポートを `summary.json` に保存する。
`--ks-bundle` を指定した場合、保存済みの全度数と元のKS統計も照合する。
`--use-saved-selection` は、過去に所属のハッシュ・件数・flow_id指紋の照合に成功した保存済みKSを使う。
別の選定runのmanifestが欠損している場合は保存済みKSからPrefixを取得し、canonical CSVから
再計算した所属件数と全度数・KS統計を照合する。
manifestが存在してハッシュが異なる場合は、現在のmanifestを検証し、Prefix台帳と所属台帳の
実ファイルのSHA-256、選定順序、再計算した所属件数とflow_id指紋の一致を確認した場合に限り再利用できる。
この経路では `--skip-content-hash` を使えない。両manifestのSHA-256と照合結果を来歴に記録する。

v3の `composition.csv` には `class_only`、`basis_class_match_flows`、`basis_same_class_flows` が
加わる。任意の `flow_detail.csv.gz` にも `class_only` が入る。旧規則は `--class-rule` を省略して実行する。
改善前後の比較とPCごとのコマンドは[通信クラスの実行手順](traffic-class.md#サービスポート推定規則の比較abc)を参照。

### 旧規則（`configs/port-composition.yaml`）

判定は独立モジュール `mawi_global_analysis.service_port`（`classify` はベクトル版、`choose` は1件版）に
あり、KSなど他の解析からも import できる。規則は次の順で最初に当てはまったものを使い、
`rule_basis` に記録する。

1. `equal`：両ポートが同じ（例：53↔53、123↔123）。そのポート。
2. `preferred`：`preferred_ports`（既定 51820 WireGuard、1194 OpenVPN、4500 IPsec NAT-T）に片方だけが含まれ、
   **どちらのポートも最初の階層（0〜1023）にない**。含まれる方。
3. `tier`：ポートの属する階層（既定 0〜1023 / 1024〜49151 / 49152〜65535）が違う。低い階層の方。
4. 同じ階層（preferred が両方・どちらもない場合を含む）。番号からはサービス側を決められない。
   - `syn_receiver`：TCPで素のSYNを観測していれば、SYNを受けた側のポート（例：52000↔60000 で
     60000 側がSYNを受けた → 60000）。
   - `undetermined`：それ以外（UDP、SYNを観測していないTCP）。サービスポートは空欄、
     `prefix_role=undetermined`（両端がPrefix内なら `internal` のまま）。

   preferred が両方でも階層が違えば3（例：4500↔51820 は `tier` で 4500）。SYNは4でだけ使い、
   1〜3の結果を変えない。設定 `same_tier.otherwise: lower_port` にすると、判定不能の代わりに
   番号が小さい方を選ぶ（`lower_in_tier`、旧規則）。`same_tier.tcp_syn_receiver: false` でSYNを使わない。

2の「最初の階層にない」という条件は、クライアントのエフェメラルポートがたまたま51820で、相手が443
のようなフローを WireGuard と誤判定しないためのもの。51820↔60000 や 51820↔40000 では 51820 が選ばれる。
設定ファイルは `--rule` で差し替えられる。全文とSHA-256を `summary.json` に記録する。
階層は0〜65535を隙間なく覆う昇順の区間でなければ停止する。最初の階層に入る preferred ポートは
効かないので停止する。

規則の限界：ポート0は（相手が階層1以外なら）常に選ばれる。同じ階層どうしのUDPと、SYNを観測
していないTCP（キャプチャ開始前に始まった接続や片方向だけ見えた通信など）は判定不能になる。
実データでは `basis_*_flows` と `no_service_port_flow_share` で各段階の件数を確認する。

202604081400 では、旧規則（同じ階層は番号が小さい方）で Overall 33,295,132 フローのうち
13,152,005（39.5%）が `lower_in_tier` だったため、この段階をSYNと判定不能に置き換えた。

## 実行

KSの出力（`--ks-bundle`）を指定して実行する。KSの `summary.json` から、KSを計算したときの
`--run` と `--selection-run` を読み取って同じものを使い、全Prefix・Overallのフロー数・パケット数・
バイト数をKSの出力と照合する。KSの `provenance` にある入力runのmanifestと入力PCAPのSHA-256、
選定runのmanifestと `prefixes.csv` のSHA-256も現在の値と照合する。既定では一致しなければ停止する。
`--run` / `--selection-run` を明示した場合は、KSの出力と違えば停止する。

```bash
DATASET=202604081400
uv run python -m mawi_global_analysis.port_composition aggregate \
  --root "$PWD" --dataset "$DATASET" \
  --ks-bundle "results/$DATASET/flow-size-ks-top24-flow-n30" \
  --selection-method top24_flow --class-rule configs/traffic-classes.yaml \
  --output "results/$DATASET/port-composition-top24-flow-n30"
```

- `--selection-method` は各行に書く分類名（`volume`、`flow_count`、`top24_flow`、`top24_packet`、`top24_byte`）。
  上位 /24 の2識別子には、対応する基準で生成された選定runが必要。
  パケット数上位には `top24-packet-n30` のKSと `top24_packet` を指定する。
  バイト数上位には `flow-size-ks-top24-byte-n30` と `top24_byte` を指定する。選定modeが `byte` と一致しなければ停止する。
- `--ks-bundle` なしでも `--run`（必要なら `--selection-run`）で実行できるが、KSとの照合は
  同じ読込の中の照合だけになる。
- `--flow-detail` を付けると、Prefixに属するフローごとの `flow_detail.csv.gz` も出す（大きい）。
- `--skip-content-hash` は大きな入力CSVのSHA-256照合を省略する（KSと同じ）。
- 出力先が既にあれば上書きせず停止する。一時ディレクトリで組み立ててから名前を変えて公開する。

## 出力

| ファイル | 内容 |
| --- | --- |
| `composition.csv` | 縦長形式。`dataset, run, selection_run, selection_method, prefix, protocol, service_port, prefix_role, flows, packets, bytes, flow_share, packet_share, byte_share` と、`service_port` は判定不能なら空欄。`basis_{equal,preferred,tier,syn_receiver,lower_in_tier,undetermined}_flows`、`tcp_syn_observed_flows`、`tcp_prefix_syn_receiver_flows`（Prefix側がSYNを受けた数。Overallは空）、`tcp_service_side_syn_receiver_flows`（SYNの受信ポートがサービスポートの数） |
| `prefix_summary.csv` | Prefixごと（先頭行は `overall_ipv4`）。総フロー数・パケット数・バイト数、判定できた（プロトコル, ポート）の種類数、フロー・パケット・バイトそれぞれで最大の `tcp/443` 形式のキーとその割合（判定不能は候補にしないが、割合の分母には含める）、TCP/UDPの割合、各 `prefix_role` の割合（`undetermined` を含む。Overallは空）、サービスポートが空欄のフローの割合 `no_service_port_flow_share`（`internal` を含む。Overallも出す）、KS値 D・x*・KSのフロー数 n、`ks_match`（`--ks-bundle` 指定時） |
| `summary.json` | 定義、規則の全文とSHA-256、入力runのprovenance（KSと同じ）、KS出力との照合結果、Overallの構成のSHA-256（`overall.composition_sha256`）、コードの識別情報、出力ファイルのSHA-256 |
| `flow_detail.csv.gz` | `--flow-detail` のときだけ。`prefix, flow_id, protocol, prefix_port, peer_port, service_port, rule_basis, prefix_role, packets, bytes`。`internal` では `prefix_port` をサービスポート側とする（判定不能なら canonical の src 側） |

- 割合の分母はそのPrefix（またはOverall）の総数。整数の合計が総数と一致することを確認している。
- Overallは各出力ディレクトリに同じ内容で入る。`overall.composition_sha256` は識別列を除いた
  Overall行のハッシュなので、同じ `--run` と同じ規則ファイルなら選定方法が違っても一致する。

## 証拠の範囲

合成データで、サービスポートの規則（SYNと判定不能を含む）、`prefix_role`、割合の合計、KSの n との一致、両端が同じPrefixの
フロー、KS出力との照合を検証した。MAWI・CAIDA実データでの集計と結果の確認は別途行う。
旧規則（schema `port-composition-v1`）での 202604081400 の集計結果は、v2 の結果と比較しない。
