from __future__ import annotations

import json
from pathlib import Path

from netreport.domain.models import ReportBundle, ScanResult


class JsonExporter:
    def export(self, result: ScanResult, summary: ReportBundle, out_dir: Path, base: str) -> Path:
        path = out_dir / f"{base}.json"
        payload = {
            "scan_result": result.model_dump(mode="json"),
            "report": summary.model_dump(mode="json"),
        }
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return path
