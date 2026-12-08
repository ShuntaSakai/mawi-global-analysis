# AI Documentation

This directory is the maintained entry point for AI agents after they read the
repository-root [AGENTS.md](../../AGENTS.md).

## Reading guide

Read [research-contract.md](research-contract.md) before changing analysis
semantics, flow/prefix/scan behavior, artifact boundaries, caching, or
provenance. It is the current repository-wide contract for those concerns.

Read [repository-architecture.md](repository-architecture.md) before changing
pipeline boundaries, artifact locations, command-line orchestration, or
notebooks.

Read [development-workflow.md](development-workflow.md) before any repository
change. It defines the required working-tree, Git, review, and completion
practices.

Read [current-state.md](current-state.md) when selecting an experiment,
running existing notebooks, assessing what has been verified, or planning
follow-up work. It is a maintained factual snapshot, not a source of
scientific conclusions.

For a concrete experiment, also read its file in `configs/`, then the relevant
implementation and tests. For the BPF-filtered PCAP selection workflow, use
[the execution runbook](../guide/real-data-execution-runbook.md).

For the separate flow-count RLS condition, its controls, fork management and
shared Raw /24 dashboard, also read [the Agurim prime guide](../guide/agurim-prime.md).

For read-only validation of saved packet/byte/flow runs at threshold 1% and
disable-heuristics 2, read [the RLS weight comparison guide](../guide/rls-weight-comparison.md).

For shared /24 totals and streamed single-run exact-frequency exports, read
[the normalized24 statistics guide](../guide/normalized24-statistics.md).

For validated three-mode comparison exports and the standalone interactive HTML,
read [the comparison dashboard guide](../guide/rls-weight-comparison-dashboard.md).

## Authority and scope

The research contract is the current repository-wide semantic authority.
Experiment configs provide the current settings for named experiments. Code and
tests establish the implemented behavior and verification evidence. If these
disagree, do not silently choose one: identify the discrepancy and ask for a
research/design decision when it changes semantics.

For native-prefix evaluation of fixed packet/byte/flow selections and direct
native-versus-normalized24 scope comparisons, read [the native comparison guide](../guide/rls-native-comparison.md).

For canonical-input **Aguri3→Agurim two-stage** packet/byte/flow experiments, read
[the two-stage guide](../guide/aguri-two-stage.md). This separate fork/validator
keeps the legacy RLS and fixed packet quickmerge, exact residual wire and immutable
new runs; it does not replace the direct-prime or legacy conditions.

For the dataset-independent 30-of-observed-/24 Random selection from saved
canonical flows, read [the Random selection guide](../guide/random-prefix-selection.md).

For the per-native-prefix flow-size ECDF versus Overall IPv4 with exact KS,
paper figures and the sort-switching dashboard, read [the flow-size KS guide](../guide/flow-size-ks.md).

For the per-native-prefix (protocol, service port) composition that shares the
KS flow definition, and the reusable service-port rule, read
[the port composition guide](../guide/port-composition.md).

For traffic classes built from that composition (hand-curated port table, dominant
class, many-ports-SYN marker), the heatmap/stacked-bar figures and the scatter
dashboard, read [the traffic class guide](../guide/traffic-class.md).
