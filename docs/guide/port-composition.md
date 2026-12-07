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
| サービスポート | 下の規則でフローの2つのポートから1つ選ぶ。向き（src/dst）には依存しない |
| `prefix_role` | `internal`（両端がPrefix内）→ `symmetric`（両ポートが同じ）→ `server`（Prefix側のポートがサービスポート）→ `client` の順に判定。Overallは空 |
| TCPの補助列 | 素のSYNを観測したフローの `initial_syn_receiver_*` だけを使う。canonicalのsrc/dstを役割とみなさない |

### サービスポートの規則（`configs/port-composition.yaml`）

判定は独立モジュール `mawi_global_analysis.service_port`（`classify` はベクトル版、`choose` は1件版）に
あり、KSなど他の解析からも import できる。規則は次の順で最初に当てはまったものを使い、
`rule_basis` に記録する。

1. `equal`：両ポートが同じ（例：53↔53、123↔123）。そのポート。
2. `preferred`：`preferred_ports`（既定 51820 WireGuard、1194 OpenVPN、4500 IPsec NAT-T）に片方だけが含まれ、
   **どちらのポートも最初の階層（0〜1023）にない**。含まれる方。
3. `tier`：ポートの属する階層（既定 0〜1023 / 1024〜49151 / 49152〜65535）が違う。低い階層の方。
4. `lower_in_tier`：同じ階層（preferred が両方・どちらもない場合を含む）。番号が小さい方。
   preferred が両方でも階層が違えば3（例：4500↔51820 は `tier` で 4500）。

2の「最初の階層にない」という条件は、クライアントのエフェメラルポートがたまたま51820で、相手が443
のようなフローを WireGuard と誤判定しないためのもの。51820↔60000 や 51820↔40000 では 51820 が選ばれる。
設定ファイルは `--rule` で差し替えられる。全文とSHA-256を `summary.json` に記録する。
階層は0〜65535を隙間なく覆う昇順の区間でなければ停止する。最初の階層に入る preferred ポートは
効かないので停止する。

規則の限界：ポート0は常に選ばれる。両方がエフェメラルポート（P2P、Linux の 32768〜60999 から
49152以上のサーバへ等）のときは小さい方が選ばれ、`server`/`client` が逆になり得る。実データでは
`basis_*_flows` で各段階の件数を確認する。

## 実行

KSの出力（`--ks-bundle`）を指定して実行する。KSの `summary.json` から、KSを計算したときの
`--run` と `--selection-run` を読み取って同じものを使い、全Prefix・Overallのフロー数・パケット数・
バイト数をKSの出力と照合する。KSの `provenance` にある入力runのmanifestと入力PCAPのSHA-256、
選定runのmanifestと `prefixes.csv` のSHA-256も現在の値と照合する（どれか一致しなければ停止）。`--run` / `--selection-run` を明示した場合、
KSの出力と違えば停止する。

```bash
DATASET=202604081400
uv run python -m mawi_global_analysis.port_composition aggregate \
  --root "$PWD" --dataset "$DATASET" \
  --ks-bundle "results/$DATASET/flow-size-ks-random24-n30-s20260408" \
  --selection-method random24 \
  --output "results/$DATASET/port-composition-random24-n30-s20260408"
```

- `--selection-method` は各行に書く分類名（例：`volume`、`flow_count`、`random24`）。英数字と `_.-` のみ。
- `--ks-bundle` なしでも `--run`（必要なら `--selection-run`）で実行できるが、KSとの照合は
  同じ読込の中の照合だけになる。
- `--flow-detail` を付けると、Prefixに属するフローごとの `flow_detail.csv.gz` も出す（大きい）。
- `--skip-content-hash` は大きな入力CSVのSHA-256照合を省略する（KSと同じ）。
- 出力先が既にあれば上書きせず停止する。一時ディレクトリで組み立ててから名前を変えて公開する。

## 出力

| ファイル | 内容 |
| --- | --- |
| `composition.csv` | 縦長形式。`dataset, run, selection_run, selection_method, prefix, protocol, service_port, prefix_role, flows, packets, bytes, flow_share, packet_share, byte_share` と、`basis_{equal,preferred,tier,lower_in_tier}_flows`、`tcp_syn_observed_flows`、`tcp_prefix_syn_receiver_flows`（Prefix側がSYNを受けた数。Overallは空）、`tcp_service_side_syn_receiver_flows`（SYNの受信ポートがサービスポートの数） |
| `prefix_summary.csv` | Prefixごと（先頭行は `overall_ipv4`）。総フロー数・パケット数・バイト数、（プロトコル, ポート）の種類数、フロー・パケット・バイトそれぞれで最大の `tcp/443` 形式のキーとその割合、TCP/UDPの割合、各 `prefix_role` の割合、KS値 D・x*・KSのフロー数 n、`ks_match`（`--ks-bundle` 指定時） |
| `summary.json` | 定義、規則の全文とSHA-256、入力runのprovenance（KSと同じ）、KS出力との照合結果、Overallの構成のSHA-256（`overall.composition_sha256`）、コードの識別情報、出力ファイルのSHA-256 |
| `flow_detail.csv.gz` | `--flow-detail` のときだけ。`prefix, flow_id, protocol, prefix_port, peer_port, service_port, rule_basis, prefix_role, packets, bytes`。`internal` では `prefix_port` をサービスポート側とする |

- 割合の分母はそのPrefix（またはOverall）の総数。整数の合計が総数と一致することを確認している。
- Overallは各出力ディレクトリに同じ内容で入る。`overall.composition_sha256` は識別列を除いた
  Overall行のハッシュなので、同じ `--run` と同じ規則ファイルなら選定方法が違っても一致する。

## 証拠の範囲

合成データで、サービスポートの規則、`prefix_role`、割合の合計、KSの n との一致、両端が同じPrefixの
フロー、KS出力との照合を検証した。MAWI・CAIDA実データでの集計と結果の確認は別途行う。
