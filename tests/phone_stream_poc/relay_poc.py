"""Test-only fixed-upstream phone relay, not Hermes SessionRelay and not deployable."""
import asyncio
import time
from urllib.parse import urlencode, urlsplit

import httpx
from fastapi import FastAPI, Request, WebSocket
from fastapi.responses import JSONResponse
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed

from phone_poc import MAX_FRAME, PATH


def create_test_relay(origin):
    parsed = urlsplit(origin)
    if parsed.scheme != 'http' or parsed.hostname != '127.0.0.1' or not parsed.port or parsed.path:
        raise ValueError('test upstream must be an explicit loopback origin')
    app = FastAPI()
    admissions = {}
    lock = asyncio.Lock()
    app.state.admissions = admissions

    @app.post('/api/phone/observe')
    async def observe(request: Request):
        # The gateway's test auth determines profile and authorizes the device. Client cannot select upstream.
        async with httpx.AsyncClient(trust_env=False, timeout=2) as client:
            response = await client.post(origin + '/api/phone/observe',
                headers={'authorization': request.headers.get('authorization', ''), 'content-type': 'application/json'},
                content=await request.body())
        if response.status_code != 200:
            return JSONResponse({'detail': 'observe refused'}, status_code=response.status_code)
        result = response.json()
        if result.get('path') != PATH or not isinstance(result.get('ticket'), str):
            return JSONResponse({'detail': 'invalid gateway reply'}, status_code=502)
        async with lock:
            now = time.monotonic()
            for key in list(admissions):
                if admissions[key] <= now:
                    del admissions[key]
            if len(admissions) >= 64:
                return JSONResponse({'detail': 'admission limit'}, status_code=503)
            admissions[result['ticket']] = now + 30
        return JSONResponse(result, headers={'Cache-Control': 'no-store'})

    @app.websocket(PATH)
    async def relay(ws: WebSocket):
        await ws.accept()
        if set(ws.query_params.keys()) != {'phone_ticket'}:
            await ws.close(4401)
            return
        ticket = ws.query_params['phone_ticket']
        async with lock:
            expiry = admissions.pop(ticket, 0)
        if expiry <= time.monotonic():
            await ws.close(4401)
            return
        url = 'ws://' + parsed.netloc + PATH + '?' + urlencode({'phone_ticket': ticket})
        try:
            async with connect(url, proxy=None, max_size=MAX_FRAME, open_timeout=2, close_timeout=2) as upstream:
                async def forward():
                    async for frame in upstream:
                        if not isinstance(frame, bytes) or not 0 < len(frame) <= MAX_FRAME:
                            raise ValueError('bad source frame')
                        await asyncio.wait_for(ws.send_bytes(frame), timeout=2)

                async def reject_input():
                    message = await ws.receive()
                    if message['type'] == 'websocket.receive':
                        await ws.close(1003, 'read-only')

                tasks = {asyncio.create_task(forward()), asyncio.create_task(reject_input())}
                try:
                    done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                    for task in done:
                        task.result()
                finally:
                    for task in tasks:
                        if not task.done():
                            task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
        except ConnectionClosed as exc:
            try:
                await ws.close(4401 if exc.rcvd and exc.rcvd.code == 4401 else 4000, 'upstream closed')
            except RuntimeError:
                pass
        except (OSError, TimeoutError, ValueError):
            try:
                await ws.close(4000, 'upstream unavailable')
            except RuntimeError:
                pass

    return app
