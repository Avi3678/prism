"""No test starts a real browser by accident: the surface lane's browser step answers "ran, found nothing new" unless a test gives its own.
The real one is tested in test_browse_real.py (PRISM_REAL_BROWSER=1) and, with fakes, in test_surface_browser.py."""
import pytest

from prism_scanner import local
from prism_scanner.lanes.probes import browse


@pytest.fixture(autouse=True)
def no_real_browser(monkeypatch, request):
    if request.module.__name__ == "test_browse_real":
        return
    original = local.signed_out_look

    def look(url, headers, remote, caps, harness, tools):
        if tools and "explore" in tools:
            return original(url, headers, remote, caps, harness, tools)
        return lambda workdir, seconds: browse.Exploration(ran=True)

    monkeypatch.setattr(local, "signed_out_look", look)
