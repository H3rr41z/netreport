"""Stage Nmap: migra ejecutar_escaneos() de execute.py. Cada escaneo se
parsea directamente a Host/Port - no se concatenan los XML crudos.

ctx.target puede ser un host único ("10.0.205.150") o un rango CIDR
("10.0.205.0/24"): Nmap acepta ambos directamente como argumento, y el
parseo identifica cada host del XML por su propia dirección, no por
ctx.target, para poder fusionar los 5 escaneos sobre varios hosts a la vez."""

from __future__ import annotations

import logging
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path

from netreport.domain.models import Host, Port, ScanResult
from netreport.ports import RunContext
from netreport.progress import StageFinished, StageStarted, SubprocessLine
from netreport.subprocess_stream import run_streaming

logger = logging.getLogger(__name__)


class NmapNotFoundError(RuntimeError):
    pass


class NmapStage:
    name = "nmap"

    def run(self, ctx: RunContext, result: ScanResult) -> ScanResult:
        if shutil.which("nmap") is None:
            raise NmapNotFoundError("No se encuentra 'nmap' en el PATH.")

        nmap_cfg = ctx.config.app.nmap
        tmp_dir = ctx.output_dir / "_tmp_nmap"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        hosts_by_address: dict[str, Host] = {}
        total = len(nmap_cfg.scans)

        for i, scan in enumerate(nmap_cfg.scans, start=1):
            tmp_xml = tmp_dir / f"scan_{i}.xml"
            cmd = ["nmap", *scan.args, "-T4", "-oX", str(tmp_xml), ctx.target]
            logger.info("[%d/%d] %s: %s", i, total, scan.title, " ".join(cmd))
            ctx.reporter.emit(
                StageStarted(stage=self.name, label=scan.title, step=i, total_steps=total)
            )

            def on_line(stream: str, line: str, stage: str = self.name) -> None:
                ctx.reporter.emit(SubprocessLine(stage=stage, stream=stream, line=line))

            proc = run_streaming(cmd, timeout=nmap_cfg.timeout_seconds, on_line=on_line)

            if proc.timed_out:
                result.errors.append(f"nmap: tiempo agotado en '{scan.title}'")
                ctx.reporter.emit(
                    StageFinished(stage=self.name, label=scan.title, ok=False, detail="timeout")
                )
                continue

            result.commands.append(" ".join(cmd))

            if proc.returncode != 0 or not tmp_xml.exists():
                detail = "\n".join(proc.stderr_tail) or "sin salida"
                result.errors.append(f"nmap: fallo en '{scan.title}': {detail}")
                ctx.reporter.emit(
                    StageFinished(stage=self.name, label=scan.title, ok=False, detail=detail)
                )
                continue

            try:
                self._merge_scan_into_hosts(tmp_xml, hosts_by_address)
            except ET.ParseError as e:
                result.errors.append(f"nmap: XML no válido en '{scan.title}': {e}")
                ctx.reporter.emit(
                    StageFinished(stage=self.name, label=scan.title, ok=False, detail=str(e))
                )
                continue
            finally:
                tmp_xml.unlink(missing_ok=True)

            ctx.reporter.emit(StageFinished(stage=self.name, label=scan.title, ok=True))

        tmp_dir.rmdir()

        if not hosts_by_address:
            result.errors.append("nmap: ningún escaneo produjo resultados.")

        result.hosts = sorted(hosts_by_address.values(), key=lambda h: h.address)
        return result

    @staticmethod
    def _merge_scan_into_hosts(xml_path: Path, hosts_by_address: dict[str, Host]) -> None:
        root = ET.parse(xml_path).getroot()

        for host_el in root.findall("host"):
            address_el = host_el.find("./address[@addrtype='ipv4']")
            if address_el is None:
                address_el = host_el.find("address")
            if address_el is None:
                continue
            address = address_el.get("addr")
            if not address:
                continue

            host = hosts_by_address.setdefault(address, Host(address=address))

            for port_el in host_el.findall("./ports/port"):
                number = int(port_el.get("portid"))
                protocol = port_el.get("protocol")
                state_el = port_el.find("state")
                state = state_el.get("state") if state_el is not None else "unknown"
                service_el = port_el.find("service")
                service = service_el.get("name") if service_el is not None else None
                version = None
                if service_el is not None:
                    parts = [service_el.get("product"), service_el.get("version")]
                    version = " ".join(p for p in parts if p) or None

                existing = next(
                    (p for p in host.ports if p.number == number and p.protocol == protocol), None
                )
                if existing is not None:
                    host.ports.remove(existing)
                host.ports.append(
                    Port(
                        number=number,
                        protocol=protocol,
                        state=state,
                        service=service,
                        version=version,
                    )
                )

            os_el = host_el.find("./os/osmatch")
            if os_el is not None and host.os_guess is None:
                host.os_guess = os_el.get("name")
