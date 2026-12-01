"""Construye el resumen compacto que se manda al LLM. Nunca se manda el
XML/JSONL crudo: más barato en tokens y el LLM no tiene que parsear nada."""

from __future__ import annotations

from pydantic import BaseModel

from netreport.domain.models import ExecutiveSummary, ScanResult, TechnicalReport

SYSTEM_PROMPT = (
    "Eres un analista de ciberseguridad. Recibes un resumen JSON de un escaneo "
    "de red (Nmap) y de una búsqueda activa de vulnerabilidades (Nuclei) sobre "
    "uno o varios hosts de laboratorio, ya autorizados. Debes devolver ÚNICAMENTE un "
    "JSON que cumpla exactamente este esquema, sin texto fuera del JSON. "
    "TODO el texto libre que escribas dentro del JSON (business_impact, "
    "top_priorities, next_steps, methodology_notes, explanation, remediation, "
    "risk_rationale) debe estar en ESPAÑOL, sin excepción:\n\n"
    "{\n"
    '  "executive": {\n'
    '    "overall_risk": "info|low|medium|high|critical",\n'
    '    "business_impact": "string",\n'
    '    "top_priorities": ["string", ...],\n'
    '    "next_steps": ["string", ...]\n'
    "  },\n"
    '  "technical": {\n'
    '    "methodology_notes": "string",\n'
    '    "findings": [\n'
    '      {"finding_id": "<uno de los id listados en los datos>", '
    '"explanation": "string", "remediation": "string"}\n'
    "    ],\n"
    '    "risk_rationale": "string"\n'
    "  }\n"
    "}\n\n"
    "Reglas estrictas:\n"
    "- No inventes CWE, CVE, CVSS ni ningún identificador: ya vienen en los datos "
    "y no te los pedimos en tu respuesta.\n"
    "- finding_id debe ser exactamente uno de los 'id' que aparecen en los datos. "
    "No inventes hallazgos nuevos.\n"
    "- Para 'methodology_notes', describe la metodología usando los comandos reales "
    "de 'commands_executed' que recibes en los datos - no escribas una metodología "
    "genérica si tienes los comandos exactos delante.\n"
    "- Para la 'explanation' de cada hallazgo: explica el mecanismo técnico real del "
    "problema (qué puede hacer un atacante y cómo, paso a paso si aplica) apoyándote en "
    "'evidence' y 'references' si están presentes - nunca una descripción superficial "
    "tipo resumen de una sola frase. Relaciona el hallazgo con el contexto real del host "
    "(sistema operativo, otros puertos/servicios abiertos en los mismos datos) en vez de "
    "una explicación genérica del CVE que valdría para cualquier host.\n"
    "- Para la 'remediation' de cada hallazgo: da una lista de pasos concretos y "
    "ordenados (verificar versión actual, aplicar el parche o cambio de configuración "
    "específico, reiniciar el servicio, verificar el resultado) - nunca una frase única "
    "y vaga como 'actualizar el software'.\n"
    "- Si un dato no está disponible, dilo explícitamente en el texto, no lo rellenes."
)


def build_digest(result: ScanResult) -> dict:
    """Resumen compacto (no el XML/JSONL crudo) para mandar al LLM. Compacto
    no significa pobre: incluye todo lo que el modelo necesita para razonar
    con fundamento (evidencia, referencias, comandos reales), solo omite el
    XML/JSONL crudo de las herramientas, que no aporta nada que el LLM deba
    parsear por su cuenta."""
    return {
        "target": result.target,
        "hosts": [
            {
                "address": h.address,
                "os_guess": h.os_guess,
                "open_ports": [
                    {
                        "port": p.number,
                        "protocol": p.protocol,
                        "service": p.service,
                        "version": p.version,
                    }
                    for p in h.open_ports
                ],
            }
            for h in result.hosts
        ],
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity.value,
                "target": f.target,
                "cwe_ids": f.cwe_ids,
                "cve_ids": f.cve_ids,
                "cvss_score": f.cvss_score,
                "evidence": f.evidence,
                "references": f.references,
            }
            for f in result.findings
        ],
        # Comandos reales ejecutados: el LLM los usa para escribir la
        # metodología con datos reales, no un texto genérico inventado.
        "commands_executed": result.commands,
        "errors_during_scan": result.errors,
    }


def user_prompt(result: ScanResult) -> str:
    import json

    return f"Datos del escaneo:\n\n{json.dumps(build_digest(result), ensure_ascii=False)}"


class LLMReportOutput(BaseModel):
    """Lo único que le pedimos al LLM. generated_by lo rellena nosotros
    después, nunca el modelo - así evitamos que el LLM lo incluya y choque
    con el valor que nosotros asignamos."""

    executive: ExecutiveSummary
    technical: TechnicalReport


def strict_json_schema() -> dict:
    """JSON Schema de LLMReportOutput en modo estricto (todo required,
    additionalProperties=false), para el response_format json_schema de Groq."""
    schema = LLMReportOutput.model_json_schema()
    for sub_schema in schema.get("$defs", {}).values():
        _enforce_strict(sub_schema)
    _enforce_strict(schema)
    return schema


def _enforce_strict(node: dict) -> None:
    if "properties" in node:
        node["required"] = list(node["properties"].keys())
        node["additionalProperties"] = False
    if isinstance(node.get("items"), dict):
        _enforce_strict(node["items"])
