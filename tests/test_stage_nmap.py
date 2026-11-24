from pathlib import Path

from netreport.domain.models import Host
from netreport.stages.nmap import NmapStage

FIXTURE = Path(__file__).parent / "fixtures" / "nmap_sample.xml"


def test_merge_scan_into_host_parses_ports_and_os():
    host = Host(address="192.168.7.5")
    NmapStage._merge_scan_into_host(FIXTURE, host)

    assert host.os_guess == "Linux 5.X"
    assert len(host.ports) == 3

    open_ports = host.open_ports
    assert {p.number for p in open_ports} == {22, 80}

    http = next(p for p in host.ports if p.number == 80)
    assert http.service == "http"
    assert http.version == "Apache httpd 2.4.49"


def test_merge_scan_deduplicates_same_port_across_scans():
    host = Host(address="192.168.7.5")
    NmapStage._merge_scan_into_host(FIXTURE, host)
    NmapStage._merge_scan_into_host(FIXTURE, host)

    assert len(host.ports) == 3
