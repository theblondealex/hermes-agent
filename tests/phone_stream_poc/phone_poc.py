"""Test-only phone ticket/stream vertical slice; NOT wired into Hermes or a device.

Uses Hermes' ticket store but deliberately accepts only the synthetic source below.
No listener is started by importing this module. Do not deploy this test harness.
"""
import asyncio
import secrets

from fastapi import FastAPI, HTTPException, Request, WebSocket
from fastapi.responses import JSONResponse
from hermes_cli.dashboard_auth.ws_tickets import TicketInvalid, consume_ticket, mint_ticket

MAX_FRAME = 4096
PATH = '/api/phone/ws'


class SyntheticPhone:
    """Test fixture, not ADB: profile -> (serial, generation, permitted, frames)."""
    def __init__(self, profiles):
        self.profiles = profiles
        self.reads = []

    def admit(self, profile, serial):
        state = self.profiles.get(profile)
        if not state or state['serial'] != serial or not state['permitted']:
            raise PermissionError('phone unavailable')
        return state['generation']

    def frame(self, profile, serial, generation, index):
        state = self.profiles.get(profile)
        if (not state or state['serial'] != serial or not state['permitted']
                or state['generation'] != generation):
            raise PermissionError('phone lease changed')
        self.reads.append((profile, serial, generation))
        frames = state['frames']
        data = frames[index % len(frames)]
        if not isinstance(data, bytes) or not 0 < len(data) <= MAX_FRAME:
            raise ValueError('invalid frame')
        return data


def create_test_app(credentials, source):
    """Explicit test credential->profile map; NOT Hermes auth or an OAuth adapter."""
    if not credentials or not isinstance(source, SyntheticPhone):
        raise ValueError('test identities and synthetic source required')
    app = FastAPI()

    @app.post('/api/phone/observe')
    async def observe(request: Request):
        # Constant-time comparison; profile comes from server configuration, not request.
        header = request.headers.get('authorization', '')
        profile = next((p for token, p in credentials.items()
                        if secrets.compare_digest(header, 'Bearer ' + token)), None)
        if profile is None:
            raise HTTPException(401, 'authentication required')
        body = await request.json()
        if not isinstance(body, dict) or set(body) != {'serial'} or not isinstance(body['serial'], str):
            raise HTTPException(400, 'serial only')
        try:
            generation = source.admit(profile, body['serial'])
        except PermissionError:
            raise HTTPException(403, 'phone unavailable')
        ticket = mint_ticket(user_id='phone-viewer', provider='phone-poc', extra={
            'hermes_home': profile, 'serial': body['serial'], 'generation': generation})
        return JSONResponse({'ticket': ticket, 'path': PATH}, headers={'Cache-Control': 'no-store'})

    @app.websocket(PATH)
    async def phone_ws(ws: WebSocket):
        # This isolated harness only trusts a single-use ticket; never accept an address or path.
        await ws.accept()
        if set(ws.query_params.keys()) != {'phone_ticket'}:
            await ws.close(4401)
            return
        try:
            info = consume_ticket(ws.query_params['phone_ticket'])
            if info.get('provider') != 'phone-poc':
                raise TicketInvalid('wrong provider')
            profile, serial, generation = info['hermes_home'], info['serial'], info['generation']
            source.admit(profile, serial)
        except (TicketInvalid, KeyError, PermissionError):
            await ws.close(4401)
            return
        # One outstanding send and no frame queue. Concurrently reject ALL client input.
        async def send_frames():
            index = 0
            while True:
                frame = source.frame(profile, serial, generation, index)
                await asyncio.wait_for(ws.send_bytes(frame), timeout=2)
                index += 1
                await asyncio.sleep(.02)

        async def reject_input():
            message = await ws.receive()
            if message['type'] == 'websocket.receive':
                await ws.close(1003, 'read-only')

        sender = asyncio.create_task(send_frames())
        receiver = asyncio.create_task(reject_input())
        try:
            done, pending = await asyncio.wait({sender, receiver}, return_when=asyncio.FIRST_COMPLETED)
            if sender in done and sender.exception():
                await ws.close(4000, 'source unavailable')
        finally:
            for task in (sender, receiver):
                if not task.done():
                    task.cancel()
            await asyncio.gather(sender, receiver, return_exceptions=True)

    return app
