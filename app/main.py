"""FastAPI transport adapter. The same router is exercised by stdlib tests."""
from fastapi import FastAPI, Request
from fastapi.responses import Response
import json
from app.service import APIError, dispatch
from app.server import SECURITY

app = FastAPI(title='SentinelOps', version='2.0.0', docs_url=None, redoc_url=None, openapi_url=None)

@app.api_route('/{path:path}', methods=['GET', 'POST', 'PATCH'])
async def route(request: Request, path: str):
    chunks = bytearray()
    async for chunk in request.stream():
        chunks.extend(chunk)
        if len(chunks) > 512000:
            return Response('{"detail":"Payload too large"}', status_code=413, media_type='application/json')
    try:
        status, kind, body = dispatch(request.method, str(request.url), dict(request.headers), bytes(chunks))
    except APIError as exc:
        status, kind, body = exc.status, 'application/json', json.dumps({'detail': exc.message}).encode()
    return Response(body, status_code=status, media_type=kind, headers=SECURITY)
