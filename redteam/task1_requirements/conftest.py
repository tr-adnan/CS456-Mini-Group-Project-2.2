"""Starts the target app from a freshly seeded database for the test run.

The target's own seed.py resets app.db, then app.py is launched on
127.0.0.1:8000. Its access log (one line per request, written by the server)
is saved to evidence/server_access_log.txt.
"""
import socket
import subprocess
import sys
import time
from datetime import datetime

import pytest
import requests

import target


def _port_in_use(host="127.0.0.1", port=8000):
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


@pytest.fixture(scope="session", autouse=True)
def target_server():
    target.EVIDENCE.mkdir(exist_ok=True)
    target.HTTP_LOG.write_text(
        f"HTTP exchanges recorded by test_requirements.py  ({datetime.now():%Y-%m-%d %H:%M:%S})\n"
        f"Target: {target.BASE}   App dir: {target.APP_DIR}\n"
        "'>' = request we sent, '<' = server response (passwords masked)\n\n",
        encoding="utf-8",
    )
    if _port_in_use():
        pytest.exit("Port 8000 is already in use. Stop the running server first; "
                    "the tests start their own copy from a freshly seeded database.", returncode=2)

    subprocess.run([sys.executable, "seed.py"], cwd=target.APP_DIR, check=True, capture_output=True)

    access_log = (target.EVIDENCE / "server_access_log.txt").open("w", encoding="utf-8")
    proc = subprocess.Popen([sys.executable, "app.py"], cwd=target.APP_DIR,
                            stdout=access_log, stderr=subprocess.STDOUT)
    try:
        deadline = time.time() + 20
        while True:
            try:
                if requests.get(target.BASE + "/", timeout=1).status_code == 200:
                    break
            except requests.ConnectionError:
                pass
            if time.time() > deadline or proc.poll() is not None:
                raise RuntimeError("target app did not start; see evidence/server_access_log.txt")
            time.sleep(0.25)
        yield proc
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        access_log.close()


@pytest.fixture(autouse=True)
def _label_log(request):
    target.log(f"{'=' * 70}\n{request.node.name}\n{'=' * 70}")
