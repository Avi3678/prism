import hashlib
import hmac


def sign(text: str, secret: str) -> str:
    return hmac.new(secret.encode(), text.encode("utf-8"), hashlib.sha256).hexdigest()


def verify(text: str, signature: str, secret: str) -> bool:
    return hmac.compare_digest(sign(text, secret), signature)
