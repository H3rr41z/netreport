from __future__ import annotations

import json
import logging

import httpx
from pydantic import ValidationError

from netreport.domain.models import ReportBundle, ScanResult
from netreport.summarizers.digest import (
    SYSTEM_PROMPT,
    LLMReportOutput,
    strict_json_schema,
    user_prompt,
)

logger = logging.getLogger(__name__)

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"


class SummarizerError(RuntimeError):
    pass


class GroqSummarizer:
    name = "groq"

    def __init__(self, api_key: str, model: str, max_retries: int = 1, timeout: float = 60.0):
        self._api_key = api_key
        self._model = model
        self._max_retries = max_retries
        self._timeout = timeout

    def summarize(self, result: ScanResult) -> ReportBundle:
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt(result)},
        ]

        last_error: Exception | None = None
        for attempt in range(self._max_retries + 1):
            try:
                raw = self._call(messages)
                parsed = LLMReportOutput(**json.loads(raw))
                bundle = ReportBundle(
                    executive=parsed.executive, technical=parsed.technical, generated_by="groq"
                )
                return _drop_unknown_finding_ids(bundle, result)
            except (httpx.HTTPError, json.JSONDecodeError, ValidationError) as e:
                last_error = e
                logger.warning("groq: intento %d falló: %s", attempt + 1, e)
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            f"Tu respuesta anterior no cumplió el esquema JSON exigido ({e}). "
                            "Repite SOLO el JSON válido."
                        ),
                    }
                )

        raise SummarizerError(f"Groq no devolvió un informe válido tras reintentar: {last_error}")

    def _call(self, messages: list[dict]) -> str:
        response = httpx.post(
            GROQ_URL,
            headers={"Authorization": f"Bearer {self._api_key}"},
            json={
                "model": self._model,
                "messages": messages,
                "response_format": {
                    "type": "json_schema",
                    "json_schema": {
                        "name": "report_bundle",
                        "strict": True,
                        "schema": strict_json_schema(),
                    },
                },
                # reasoning_effort junto con response_format=json_schema (modo
                # strict) causa fallos intermitentes de validación JSON en
                # este modelo (400 json_validate_failed) con ciertos prompts
                # reales - se omite para priorizar una respuesta válida sobre
                # un razonamiento más largo.
                # Explicaciones y remediaciones ahora piden más profundidad
                # (mecanismo técnico, pasos de remediación) por hallazgo.
                "max_completion_tokens": 8192,
                "temperature": 0.2,
            },
            timeout=self._timeout,
        )
        response.raise_for_status()
        return response.json()["choices"][0]["message"]["content"]


def _drop_unknown_finding_ids(bundle: ReportBundle, result: ScanResult) -> ReportBundle:
    """Defensa en profundidad: aunque se lo pedimos en el prompt, descartamos
    cualquier finding_id que el LLM haya inventado y no exista en los datos."""
    valid_ids = {f.id for f in result.findings}
    bundle.technical.findings = [n for n in bundle.technical.findings if n.finding_id in valid_ids]
    return bundle
