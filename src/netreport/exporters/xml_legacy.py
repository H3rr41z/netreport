"""Regenera el formato AAAA-M-D.xml de la práctica original, pero a partir
del modelo de dominio ya unificado (Nmap + Nuclei), no del XML crudo de Nmap.
Es una exportación completa - lleva todo lo que también va al PDF (CVSS,
evidencia, referencias, metodología, narrativa de la IA) para que sirva como
fuente de datos real y no como un resumen parcial."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from netreport.domain.models import ReportBundle, ScanResult


class XmlLegacyExporter:
    def export(self, result: ScanResult, summary: ReportBundle, out_dir: Path, base: str) -> Path:
        root = ET.Element(
            "netreport", objetivo=result.target, fecha=result.started_at.date().isoformat()
        )

        hosts_el = ET.SubElement(root, "hosts")
        for host in result.hosts:
            host_el = ET.SubElement(hosts_el, "host", direccion=host.address)
            if host.os_guess:
                host_el.set("sistema_operativo", host.os_guess)
            for port in host.ports:
                ET.SubElement(
                    host_el,
                    "puerto",
                    numero=str(port.number),
                    protocolo=port.protocol,
                    estado=port.state,
                    servicio=port.service or "",
                    version=port.version or "",
                )

        narratives_by_id = {n.finding_id: n for n in summary.technical.findings}

        findings_el = ET.SubElement(root, "hallazgos")
        for finding in result.findings_by_severity():
            f_el = ET.SubElement(
                findings_el,
                "hallazgo",
                id=finding.id,
                fuente=finding.source,
                severidad=finding.severity.value,
                objetivo=finding.target,
            )
            ET.SubElement(f_el, "titulo").text = finding.title
            if finding.cwe_ids:
                ET.SubElement(f_el, "cwe").text = ", ".join(finding.cwe_ids)
            if finding.cve_ids:
                ET.SubElement(f_el, "cve").text = ", ".join(finding.cve_ids)
            if finding.cvss_score is not None:
                ET.SubElement(f_el, "cvss").text = str(finding.cvss_score)
            if finding.evidence:
                ET.SubElement(f_el, "evidencia").text = finding.evidence
            if finding.references:
                refs_el = ET.SubElement(f_el, "referencias")
                for ref in finding.references:
                    ET.SubElement(refs_el, "referencia").text = ref

            narrative = narratives_by_id.get(finding.id)
            if narrative:
                ET.SubElement(f_el, "explicacion").text = narrative.explanation
                ET.SubElement(f_el, "remediacion").text = narrative.remediation

        resumen_el = ET.SubElement(root, "resumen", generado_por=summary.generated_by)
        ET.SubElement(resumen_el, "riesgo_global").text = summary.executive.overall_risk.value
        ET.SubElement(resumen_el, "impacto_negocio").text = summary.executive.business_impact

        prioridades_el = ET.SubElement(resumen_el, "prioridades")
        for item in summary.executive.top_priorities:
            ET.SubElement(prioridades_el, "prioridad").text = item

        pasos_el = ET.SubElement(resumen_el, "proximos_pasos")
        for item in summary.executive.next_steps:
            ET.SubElement(pasos_el, "paso").text = item

        ET.SubElement(resumen_el, "fundamento_riesgo").text = summary.technical.risk_rationale

        metodologia_el = ET.SubElement(root, "metodologia")
        ET.SubElement(metodologia_el, "notas").text = summary.technical.methodology_notes
        comandos_el = ET.SubElement(metodologia_el, "comandos_ejecutados")
        for command in result.commands:
            ET.SubElement(comandos_el, "comando").text = command

        errores_el = ET.SubElement(root, "errores")
        for error in result.errors:
            ET.SubElement(errores_el, "error").text = error

        path = out_dir / f"{base}.xml"
        ET.indent(root)
        ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)
        return path
