"""Interfaces (puertos) del pipeline. Cada implementación concreta (adaptador)
vive en stages/, summarizers/, renderers/ o exporters/."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from netreport.domain.models import ReportBundle, ScanResult


@dataclass
class RunContext:
    target: str
    output_dir: Path
    config: Settings  # noqa: F821 - import real evitado para no crear ciclo


class Stage(Protocol):
    name: str

    def run(self, ctx: RunContext, result: ScanResult) -> ScanResult: ...


class Summarizer(Protocol):
    name: str

    def summarize(self, result: ScanResult) -> ReportBundle: ...


class Renderer(Protocol):
    def render(
        self, result: ScanResult, summary: ReportBundle, out_dir: Path, base: str
    ) -> list[Path]: ...


class Exporter(Protocol):
    def export(
        self, result: ScanResult, summary: ReportBundle, out_dir: Path, base: str
    ) -> Path: ...
