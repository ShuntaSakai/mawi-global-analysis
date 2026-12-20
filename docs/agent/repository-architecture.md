# Repository Architecture

The repository separates reusable packet-derived observations from
experiment-specific interpretation and CLI-driven aggregation.

| Directory | Responsibility |
| --- | --- |
| `configs/` | Self-contained YAML definitions for named experiments. |
| `data/` | Local raw captures and reusable processed/cache artifacts by dataset. |
| `docs/` | Maintained execution guides and research contracts. |
| `results/` | Run-specific artifacts and manifests. |
| `scripts/` | Focused operational and validation utilities. |
| `src/` | Python package implementing pipeline stages and artifact contracts. |
| `tests/` | Unit and integration coverage with fixture inputs. |
| `vendor/` | Repository-vendored external source, including Agurim. |

## Data flow

```text
raw data
  -> reusable processed/cache artifacts
  -> run-specific results
  -> aggregation CLIs (KS, composition, classes) and their figures
```

Raw captures are resolved into dataset inputs. The pipeline derives canonical
flows and BPF-filtered Aguri artifacts that can be reused when their semantic
identities match. Direct Prime and Two-stage derive selector input from the
IPv4 TCP/UDP subset of canonical flows. A named run then writes interpretation artifacts such as scan labels,
prefix ledgers, membership mappings, and a run manifest under `results/`.
The ranked /24 CLI uses the saved no-timeout canonical CSV with its adjacent
manifest. A single temporary SQLite population supports three independent top-30
rankings and a shared membership scan. Each selection mode owns its own
immutable run directory. The integrated dashboards consume independently
verified bundles under five method identities.

Separate aggregation CLIs (`flow_size_ks`, `port_composition`, `traffic_class`)
load those artifacts to make aggregations and figures explicit rather than
embedding figure-specific aggregation in the pipeline. The former notebooks,
batch runner and DITL one-packet context workflow were removed on 2026-12-08.
