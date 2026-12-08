"""No test starts a real browser by accident: the surface lane's browser step answers "ran, found nothing new" unless a test gives its own.
The real one is tested in test_browse_real.py (SNARE_REAL_BROWSER=1) and, with fakes, in test_surface_browser.py."""
import pytest

from snare_scanner import local
from snare_scanner.lanes.probes import browse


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


@pytest.fixture(scope="session")
def fake_deep_scan(tmp_path_factory):
    """A stand-in folder for the installed deep scan: the suite never needs the real engine (nor the deep-scan/ folder of this repository)."""
    folder = tmp_path_factory.mktemp("fake-deep-scan")
    (folder / "pyproject.toml").write_text("[project]\nname = 'fake'\n")
    (folder / "deep_scan/config").mkdir(parents=True)
    (folder / "deep_scan/config/settings.py").write_text('image: str = Field(default="example.test/deep-scan-sandbox:1", alias="DEEP_SCAN_IMAGE")\n')
    return folder


@pytest.fixture(autouse=True)
def deep_scan_present(monkeypatch, request, fake_deep_scan):
    """Tests run with a deep scan 'installed' at a fake folder; a test that wants it absent deletes SNARE_DEEP_SCAN_DIR."""
    if request.module.__name__ in ("test_deep_scan", "test_no_vendor"):
        return
    monkeypatch.setenv("SNARE_DEEP_SCAN_DIR", str(fake_deep_scan))
