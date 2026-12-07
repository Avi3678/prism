import hashlib
import hmac

from prism_scanner.signing import verify


def test_verify_accepts_the_exact_bytes_and_rejects_anything_else():
    text = '{"scan_id":"s1"}'
    sig = hmac.new(b"k", text.encode(), hashlib.sha256).hexdigest()
    assert verify(text, sig, "k")
    assert not verify(text + " ", sig, "k") and not verify(text, sig, "other")
