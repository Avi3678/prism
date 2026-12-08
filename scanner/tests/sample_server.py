"""The invoices sample app in a thread, for tests that send real requests to it. Modes are environment variables the app reads per request."""
from __future__ import annotations

import importlib.util
import threading
from contextlib import contextmanager
from pathlib import Path

SERVER = Path(__file__).resolve().parents[2] / "examples" / "invoices-app" / "server.py"
ANA = {"username": "ana@example.test", "password": "ana-test-password"}
BEN = {"username": "ben@example.test", "password": "ben-test-password"}
SAMPLE_ENV = {"SNARE_A_USERNAME": ANA["username"], "SNARE_A_PASSWORD": ANA["password"], "SNARE_B_USERNAME": BEN["username"],
              "SNARE_B_PASSWORD": BEN["password"], "SNARE_MODEL_PROVIDER": "none"}
MODES = ("FIXED", "OVERBLOCK", "LIMIT", "TELLS", "CHAT")


@contextmanager
def sample_app(monkeypatch, **modes):
    """A fresh copy of the sample (its sessions and limit counters start empty) on a free port; yields its address."""
    for name in MODES:
        monkeypatch.delenv(name, raising=False)
    for name, value in modes.items():
        monkeypatch.setenv(name, value)
    spec = importlib.util.spec_from_file_location("invoices_app_for_tests", SERVER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    srv = mod.make_server(0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}"
    finally:
        srv.shutdown()
        srv.server_close()
