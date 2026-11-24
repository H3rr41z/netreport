from __future__ import annotations

import json
import logging

import httpx
from pydantic import ValidationError

from netreport.domain.models import ReportBundle, ScanResult
from netreport.summarizers.digest import SYSTEM_PROMPT, LLMReportOutput, user_prompt
from netreport.summarizers.groq import SummarizerError, _drop_unknown_finding_ids

logger = logging.getLogger(__name__)

GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"


class GeminiSummarizer:
    """Fallback si Groq falla (cuota, red). Misma interfaz Summarizer, misma
    regla: el LLM no genera CWE/CVE, solo narra lo que ya hay en los datos."""

    name = "gemini"

    def __init__(self, api_key: str, model: str, max_retries: int = 1, timeout: float = 60.0):
        self._api_key = api_key
        self._model = model
        self._max_retries = max_retries
        self._timeout = timeout

    def summarize(self, result: ScanResult) -> ReportBundle:
        prompt = f"{SYSTEM_PROMPT}\n\n{user_prompt(result)}"

        last_error: Exception | None = None
        for attempt in range(self._max_retries + 1):
            try:
                raw = self._call(prompt)
                parsed = LLMReportOutput(**json.loads(raw))
                bundle = ReportBundle(
                    executive=parsed.executive, technical=parsed.technical, generated_by="gemini"
                )
                return _drop_unknown_finding_ids(bundle, result)
            except (httpx.HTTPError, json.JSONDecodeError, ValidationError) as e:
                last_error = e
                logger.warning("gemini: intento %d falló: %s", attempt + 1, e)
                prompt += (
                    f"\n\nTu respuesta anterior no cumplió el esquema ({e}). "
                    "Repite SOLO el JSON válido."
                )

        raise SummarizerError(f"Gemini no devolvió un informe válido tras reintentar: {last_error}")

    def _call(self, prompt: str) -> str:
        url = GEMINI_URL.format(model=self._model)
        response = httpx.post(
            url,
            params={"key": self._api_key},
            json={
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"responseMimeType": "application/json"},
            },
            timeout=self._timeout,
        )
        response.raise_for_status()
        return response.json()["candidates"][0]["content"]["parts"][0]["text"]
