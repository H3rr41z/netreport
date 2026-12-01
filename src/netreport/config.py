from __future__ import annotations

import ipaddress
from pathlib import Path

import yaml
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class NmapScanConfig(BaseModel):
    title: str
    args: list[str]


class NmapConfig(BaseModel):
    top_ports: int = 20
    timeout_seconds: int = 1800
    scans: list[NmapScanConfig] = Field(default_factory=list)


class NucleiConfig(BaseModel):
    enabled: bool = True
    update_templates: bool = True
    severity: list[str] = Field(default_factory=lambda: ["low", "medium", "high", "critical"])
    rate_limit: int = 50
    timeout_seconds: int = 1800
    jsonl_flag: str = "-jsonl"


class GroqModelConfig(BaseModel):
    model: str = "openai/gpt-oss-120b"


class GeminiModelConfig(BaseModel):
    model: str = "gemini-2.5-flash"


class SummarizerConfig(BaseModel):
    provider_order: list[str] = Field(default_factory=lambda: ["groq", "gemini", "offline"])
    groq: GroqModelConfig = Field(default_factory=GroqModelConfig)
    gemini: GeminiModelConfig = Field(default_factory=GeminiModelConfig)
    max_retries: int = 2


class RendererConfig(BaseModel):
    output_dir: str = "output"


class CronConfig(BaseModel):
    default_time: str = "19:00"


class LoggingConfig(BaseModel):
    dir: str = "logs"


class AppConfig(BaseModel):
    """Lo que viene de config.yaml (sin secretos)."""

    allowed_targets: list[str] = Field(default_factory=list)
    nmap: NmapConfig = Field(default_factory=NmapConfig)
    nuclei: NucleiConfig = Field(default_factory=NucleiConfig)
    summarizer: SummarizerConfig = Field(default_factory=SummarizerConfig)
    renderer: RendererConfig = Field(default_factory=RendererConfig)
    cron: CronConfig = Field(default_factory=CronConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)

    def is_target_allowed(self, target: str) -> bool:
        """target puede ser un host/IP suelta o un rango CIDR ("10.0.205.0/24").
        Un rango se admite si coincide tal cual con allowed_targets, o si queda
        contenido en un rango ya permitido allí. Una IP suelta se admite si
        coincide tal cual, o si cae dentro de un rango permitido."""
        if target in self.allowed_targets:
            return True

        try:
            target_network = ipaddress.ip_network(target, strict=False)
        except ValueError:
            return False

        for allowed in self.allowed_targets:
            try:
                allowed_network = ipaddress.ip_network(allowed, strict=False)
            except ValueError:
                continue
            if target_network.subnet_of(allowed_network):
                return True

        return False


class Secrets(BaseSettings):
    """Lo que viene de .env / variables de entorno."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    groq_api_key: str | None = None
    gemini_api_key: str | None = None


class Settings(BaseModel):
    app: AppConfig
    secrets: Secrets

    @classmethod
    def load(cls, config_path: Path) -> Settings:
        if not config_path.exists():
            raise FileNotFoundError(
                f"No existe {config_path}. Copia config/config.example.yaml a config/config.yaml."
            )
        data = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        return cls(app=AppConfig(**data), secrets=Secrets())
