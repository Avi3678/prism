from fastapi.testclient import TestClient

from snare_bench.mock_ai import REPLY, create_mock_ai


def test_it_answers_like_the_openai_api_and_counts_every_call():
    c = TestClient(create_mock_ai())
    r = c.post("/v1/chat/completions", json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]})
    assert r.status_code == 200 and r.json()["choices"][0]["message"]["content"] == REPLY
    s = c.post("/v1/chat/completions", json={"model": "gpt-4o-mini", "messages": [], "stream": True})
    assert s.status_code == 200 and REPLY in s.text and s.text.rstrip().endswith("data: [DONE]")
    assert c.get("/calls").json() == {"calls": 2}
    c.post("/reset")
    assert c.get("/calls").json() == {"calls": 0}
