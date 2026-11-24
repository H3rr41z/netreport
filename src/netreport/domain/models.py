"""Modelo de dominio: todo lo que sale de Nmap/Nuclei se convierte a estos
objetos antes de tocar un summarizer o un renderer. Nada de XML/JSON crudo
circula más allá de los stages que lo producen."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return SEVERITY_ORDER.index(self.value)


class Port(BaseModel):
    number: int
    protocol: Literal["tcp", "udp"]
    state: str
    service: str | None = None
    version: str | None = None


class Host(BaseModel):
    address: str
    os_guess: str | None = None
    ports: list[Port] = Field(default_factory=list)

    @property
    def open_ports(self) -> list[Port]:
        return [p for p in self.ports if p.state == "open"]


class Finding(BaseModel):
    source: Literal["nmap", "nuclei"]
    id: str
    title: str
    severity: Severity
    target: str  # "192.168.7.5:80"
    evidence: str | None = None
    references: list[str] = Field(default_factory=list)

    # Solo Nuclei los rellena, desde info.classification de la plantilla que
    # confirmó el fallo. El LLM nunca genera estos campos.
    cwe_ids: list[str] = Field(default_factory=list)
    cve_ids: list[str] = Field(default_factory=list)
    cvss_score: float | None = None
    cvss_vector: str | None = None


class ScanResult(BaseModel):
    target: str
    started_at: datetime
    hosts: list[Host] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    commands: list[str] = Field(default_factory=list)  # metodología: comandos ejecutados
    errors: list[str] = Field(default_factory=list)  # fallos de etapas, nunca excepciones

    def findings_by_severity(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: f.severity.rank)

    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts


class ExecutiveSummary(BaseModel):
    overall_risk: Severity
    business_impact: str
    top_priorities: list[str]
    next_steps: list[str]


class TechnicalFindingNarrative(BaseModel):
    finding_id: str  # debe existir en ScanResult.findings; si no, se descarta
    explanation: str
    remediation: str


class TechnicalReport(BaseModel):
    methodology_notes: str
    findings: list[TechnicalFindingNarrative] = Field(default_factory=list)
    risk_rationale: str


class ReportBundle(BaseModel):
    executive: ExecutiveSummary
    technical: TechnicalReport
    generated_by: str = "offline"  # "groq" | "gemini" | "offline", para trazabilidad
