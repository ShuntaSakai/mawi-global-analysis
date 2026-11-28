"""Strict experiment configuration loading."""

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ExperimentMetadataConfig(StrictModel):
    name: str = Field(min_length=1)
    description: str = Field(min_length=1)


class FlowConfig(StrictModel):
    protocols: list[Literal["tcp", "udp"]] = Field(
        default_factory=lambda: ["tcp", "udp"], min_length=1
    )
    inactive_timeout_seconds: float | None = Field(default=None, gt=0)

    @model_validator(mode="after")
    def require_unique_protocols(self) -> "FlowConfig":
        if len(set(self.protocols)) != len(self.protocols):
            raise ValueError("flow protocols must not contain duplicates")
        return self


class PrefixConfig(StrictModel):
    ip_version: Literal[4, 6]
    candidate_sources: list[Literal["src_prefix", "dst_prefix"]]
    min_prefix_length: int = Field(ge=0, le=128)
    containment_strategy: Literal["prefer_broader"]
    membership_mode: Literal["src_or_dst", "dst_only"]
    normalized_24_enabled: bool
    top_k: int | None = Field(default=None, gt=0)

    @model_validator(mode="after")
    def validate_prefix_length_for_ip_version(self) -> "PrefixConfig":
        max_prefix_length = 32 if self.ip_version == 4 else 128
        if self.min_prefix_length > max_prefix_length:
            raise ValueError(
                f"IPv{self.ip_version} min_prefix_length must not exceed "
                f"{max_prefix_length}"
            )
        return self


class StrictScanConfig(StrictModel):
    enabled: bool
    min_pattern_count: int | None = Field(default=None, gt=0)
    min_unique_targets: int | None = Field(default=None, gt=0)

    @model_validator(mode="after")
    def require_thresholds_when_enabled(self) -> "StrictScanConfig":
        if self.enabled and (
            self.min_pattern_count is None or self.min_unique_targets is None
        ):
            raise ValueError("enabled strict scan mode requires explicit thresholds")
        return self


class BroadScanConfig(StrictModel):
    """Enable `syn_only_observed` removal expansion for strict scan-like sources.

    This flag intentionally has no independent behavioral-detector thresholds.
    """

    enabled: bool


class ScanConfig(StrictModel):
    window_size_seconds: int = Field(gt=0)
    window_step_seconds: int = Field(gt=0)
    window_anchor: Literal["capture_start"] = "capture_start"
    window_membership: Literal["[start,end)"] = "[start,end)"
    strict: StrictScanConfig
    broad: BroadScanConfig


class AguriConfig(StrictModel):
    aguri3_executable: str | None = None
    agurim_executable: str | None = None
    options: list[str] = Field(default_factory=list)


class AnalysisConfig(StrictModel):
    overall_ip_scope: Literal["ipv4", "ipv6", "ipv4_ipv6"]


class ExperimentConfig(StrictModel):
    experiment: ExperimentMetadataConfig
    flow: FlowConfig
    prefix: PrefixConfig
    scan: ScanConfig
    aguri: AguriConfig
    analysis: AnalysisConfig

    @model_validator(mode="after")
    def validate_baseline_scope(self) -> "ExperimentConfig":
        if self.experiment.name == "baseline":
            if self.prefix.ip_version != 4:
                raise ValueError("baseline requires an IPv4 prefix analysis scope")
            if self.prefix.candidate_sources != ["src_prefix", "dst_prefix"]:
                raise ValueError(
                    "baseline requires src_prefix and dst_prefix candidate sources"
                )
            if self.prefix.membership_mode != "src_or_dst":
                raise ValueError("baseline requires src_or_dst prefix membership")
            if self.prefix.top_k is not None:
                raise ValueError("baseline requires no corrected top-k limit")
            if self.analysis.overall_ip_scope != "ipv4":
                raise ValueError("baseline requires an IPv4 overall analysis scope")
        return self


def load_config(path: Path) -> ExperimentConfig:
    """Load one self-contained YAML experiment configuration."""
    with path.open(encoding="utf-8") as config_file:
        raw_config = yaml.safe_load(config_file)
    return ExperimentConfig.model_validate(raw_config)


def parse_saved_config(text: str) -> ExperimentConfig:
    """Read manifest YAML, including the obsolete null field in saved canonical runs."""
    raw_config = yaml.safe_load(text)
    if isinstance(raw_config, dict) and "legacy" in raw_config and raw_config["legacy"] is None:
        del raw_config["legacy"]
    return ExperimentConfig.model_validate(raw_config)
