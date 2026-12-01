"""Índice de escaneos pasados para la GUI web. Un JSON pequeño por
ejecución en output_dir/_history/, separado de los artefactos grandes
(PDF/JSON/XML) para poder listar el historial sin tener que abrir cada
JSON completo de resultado."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

HISTORY_DIRNAME = "_history"


def history_dir(output_dir: Path) -> Path:
    return output_dir / HISTORY_DIRNAME


def make_history_id(started_at: datetime) -> str:
    # ISO 8601 con ':' sustituido: nombre de archivo válido en cualquier SO.
    return started_at.strftime("%Y-%m-%dT%H-%M-%S")


def write_history_entry(output_dir: Path, entry: dict[str, Any]) -> Path:
    directory = history_dir(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{entry['id']}.json"
    path.write_text(json.dumps(entry, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def list_history(output_dir: Path) -> list[dict[str, Any]]:
    directory = history_dir(output_dir)
    if not directory.is_dir():
        return []
    entries = []
    for path in directory.glob("*.json"):
        try:
            entries.append(json.loads(path.read_text(encoding="utf-8")))
        except (json.JSONDecodeError, OSError):
            continue
    entries.sort(key=lambda e: e.get("started_at", ""), reverse=True)
    return entries


def read_history_entry(output_dir: Path, entry_id: str) -> dict[str, Any] | None:
    """entry_id viene de la URL (path param) - nunca debe poder escapar de
    _history/. Validación explícita en vez de confiar solo en resolve()."""
    if "/" in entry_id or "\\" in entry_id or entry_id in ("..", "."):
        return None
    directory = history_dir(output_dir)
    candidate = (directory / f"{entry_id}.json").resolve()
    if directory.resolve() not in candidate.parents or not candidate.is_file():
        return None
    try:
        return json.loads(candidate.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def build_history_entry(
    *,
    entry_id: str,
    target: str,
    started_at: str,
    finished_at: str,
    scan_result_json: dict[str, Any],
    report_json: dict[str, Any],
    files: dict[str, str],
) -> dict[str, Any]:
    """Construye el dict de la Feature 1 a partir de lo que ya hay en el
    .json exportado por el pipeline (scan_result + report), sin tener que
    volver a tocar ScanResult/ReportBundle directamente."""
    findings = scan_result_json.get("findings", [])
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = f.get("severity")
        if sev in severity_counts:
            severity_counts[sev] += 1

    executive = report_json.get("executive", {})
    return {
        "id": entry_id,
        "target": target,
        "started_at": started_at,
        "finished_at": finished_at,
        "severity_counts": severity_counts,
        "overall_risk": executive.get("overall_risk"),
        "generated_by": report_json.get("generated_by"),
        "files": files,
    }


def extract_findings_summary(scan_result_json: dict[str, Any]) -> list[dict[str, Any]]:
    """Lista reducida de hallazgos (Feature 3) a partir del .json ya
    exportado - no requiere acceso al ScanResult en memoria."""
    return [
        {
            "id": f.get("id"),
            "title": f.get("title"),
            "severity": f.get("severity"),
            "target": f.get("target"),
            "cwe_ids": f.get("cwe_ids", []),
            "cve_ids": f.get("cve_ids", []),
            "cvss_score": f.get("cvss_score"),
        }
        for f in scan_result_json.get("findings", [])
    ]


def extract_executive_summary(report_json: dict[str, Any]) -> dict[str, Any]:
    """Datos para la vista previa del informe (Feature 4): el mismo
    ExecutiveSummary que ya redactó el LLM, tal cual, más el proveedor."""
    executive = report_json.get("executive", {})
    return {
        "overall_risk": executive.get("overall_risk"),
        "business_impact": executive.get("business_impact"),
        "top_priorities": executive.get("top_priorities", []),
        "next_steps": executive.get("next_steps", []),
        "generated_by": report_json.get("generated_by"),
    }
