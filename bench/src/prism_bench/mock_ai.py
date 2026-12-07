"""An OpenAI-compatible stand-in: no real AI spend, and it counts every call that reached the 'provider'."""
from __future__ import annotations

import json
import time

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse

REPLY = "pong"


def create_mock_ai() -> FastAPI:
    app = FastAPI()
    app.state.calls = 0

    @app.post("/v1/chat/completions")
    async def completions(req: Request):
        body = await req.json()
        app.state.calls += 1
        base = {"id": "chatcmpl-bench", "created": int(time.time()), "model": body.get("model", "gpt-4o-mini")}
        if body.get("stream"):
            def events():
                chunk = {**base, "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"role": "assistant", "content": REPLY}, "finish_reason": None}]}
                yield f"data: {json.dumps(chunk)}\n\n"
                end = {**base, "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}
                yield f"data: {json.dumps(end)}\n\n"
                yield "data: [DONE]\n\n"
            return StreamingResponse(events(), media_type="text/event-stream")
        return JSONResponse({**base, "object": "chat.completion", "choices": [{"index": 0, "message": {"role": "assistant", "content": REPLY}, "finish_reason": "stop"}],
                             "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}})

    @app.get("/calls")
    async def calls() -> dict:
        return {"calls": app.state.calls}

    @app.post("/reset")
    async def reset() -> dict:
        app.state.calls = 0
        return {"ok": True}

    return app
