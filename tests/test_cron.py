from pathlib import Path

import pytest

from netreport.scheduling.cron import build_cron_line, parse_hhmm


def test_build_cron_line_contains_schedule_and_marker():
    line = build_cron_line(
        19, 0, "192.168.7.5", Path("config/config.yaml"), python_exe="/usr/bin/python3"
    )
    assert line.startswith("0 19 * * *")
    assert "netreport.cli run" in line
    assert "--target 192.168.7.5" in line
    assert line.endswith("# netreport")


def test_build_cron_line_rejects_invalid_hour():
    with pytest.raises(ValueError):
        build_cron_line(24, 0, "192.168.7.5", Path("config/config.yaml"))


def test_parse_hhmm():
    assert parse_hhmm("19:00") == (19, 0)
    assert parse_hhmm("9:5") == (9, 5)
