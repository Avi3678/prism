"""The list page a fake replay needs beside a record: account A's /invoices links its invoice, account B's does not, and a signed-out
visitor is sent to sign in. Without it nothing shows whose the record is, so no leak of it is proven."""


def list_url(record_url: str) -> str:
    return record_url.split("/api/")[0].split("/invoices")[0] + "/invoices"


def list_rows(record_url: str, who: str) -> list[dict]:
    record = record_url.rstrip("/").rsplit("/", 1)[-1]
    status, body = {"A": (200, f'<a href="/invoices/{record}">One</a>'), "B": (200, "<p>No invoices</p>"), "anon": (302, "")}[who]
    return [{"url": list_url(record_url), "status": status, "body": body}]
