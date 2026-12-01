import sys

from netreport.subprocess_stream import run_streaming


def test_run_streaming_reports_each_line_in_order():
    script = (
        "import sys\n"
        "for i in range(5):\n"
        "    print(f'line{i}')\n"
        "    sys.stdout.flush()\n"
    )
    lines: list[tuple[str, str]] = []
    proc = run_streaming(
        [sys.executable, "-c", script],
        timeout=10,
        on_line=lambda stream, line: lines.append((stream, line)),
    )

    assert proc.returncode == 0
    assert not proc.timed_out
    stdout_lines = [line for stream, line in lines if stream == "stdout"]
    assert stdout_lines == [f"line{i}" for i in range(5)]


def test_run_streaming_captures_stderr_tail_on_failure():
    script = "import sys\nsys.stderr.write('boom\\n')\nsys.exit(1)\n"
    proc = run_streaming(
        [sys.executable, "-c", script],
        timeout=10,
        on_line=lambda stream, line: None,
    )

    assert proc.returncode == 1
    assert not proc.timed_out
    assert "boom" in proc.stderr_tail


def test_run_streaming_kills_process_on_timeout():
    script = "import time\ntime.sleep(5)\n"
    proc = run_streaming(
        [sys.executable, "-c", script],
        timeout=0.2,
        on_line=lambda stream, line: None,
    )

    assert proc.timed_out
    assert proc.returncode is not None  # el proceso quedó realmente terminado, no colgado
