"""Separate-process local transport test. Test fixtures are not a deployable server."""
import asyncio
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import unittest

# Direct execution must import the worktree, not a separately installed Hermes.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))


async def child(role, root, secret, gateway):
    ready_fd = os.dup(1)
    import httpx
    import uvicorn
    from fastapi import FastAPI, Header, HTTPException
    from websockets.asyncio.client import connect
    from hermes_cli import browser_credential, phone_stream, web_server, mcp_startup
    from hermes_cli.dashboard_auth import ws_tickets
    from hermes_cli.web_routers import chat_ws, display
    from hermes_cli import web_server_session_relay as relay_mod
    from tui_gateway import ws as gateway_ws

    root = Path(root)
    web_server.app.state.auth_required = True
    web_server.app.state.bound_host = None
    phone_stream.TRUSTED_PROFILE_ADMISSION = True  # test-only; production remains disabled
    mcp_startup.start_deferred_mcp_discovery_now = lambda: None
    gateway_ws._note_dashboard_client_activity = lambda **kwargs: None
    if role == 'relay':
        from hermes_cli.dashboard_auth import clear_providers, register_provider
        from tests.hermes_cli.conftest_dashboard_auth import StubAuthProvider
        clear_providers()
        register_provider(StubAuthProvider())
        app = web_server.app
        app.state.bound_host = '127.0.0.1'
        app.state.auth_required = True
    else:
        app = FastAPI()
        app.include_router(chat_ws.router)
        app.include_router(display.router)
        ws_tickets.TTL_SECONDS = 30 if os.environ.get('PHONE_STREAM_TEST_SERIAL') else 1
    browser_credential.rotate('initial-test-browser-credential')

    def allowed(key):
        if key != secret:
            raise HTTPException(403)

    @app.post('/test/ticket')
    async def ticket(x_test_key: str = Header(default='')):
        allowed(x_test_key)
        extra = {'sign_in': browser_credential.generation()} if role == 'relay' else None
        return {'ticket': ws_tickets.mint_ticket(user_id='test-owner', provider='basic', extra=extra)}

    @app.post('/test/signout')
    async def signout(x_test_key: str = Header(default='')):
        allowed(x_test_key)
        return browser_credential.rotate('rotated-test-browser-credential')

    if role == 'gateway':
        from types import SimpleNamespace
        from hermes_cli.phone_capture import coordinator
        import hermes_constants
        hermes_constants.get_default_hermes_root = lambda: root
        phone = coordinator.Phone(state_dir=root / 'phone-state')
        phone.inventory = lambda: {os.environ.get('PHONE_STREAM_TEST_SERIAL', 'serial'): 'usb:1-1/transport_id:1'}
        phone_stream._core = lambda: SimpleNamespace(Phone=lambda: phone, SERIAL=coordinator.SERIAL)
        live_serial = os.environ.get('PHONE_STREAM_TEST_SERIAL')
        phone.human(live_serial or 'serial')

        if not live_serial:
            async def packets(profile, serial, generation):
                while True:
                    await phone_stream.revalidate(profile, serial, generation)
                    yield ('synthetic-phone-frame' + ('-other' if gateway == 'other' else '')).encode()
                    await asyncio.sleep(.05)
            phone_stream.packets = packets
        else:
            phone_stream._SCRCPY_ENCODER = os.environ.get('PHONE_STREAM_TEST_ENCODER')
            real_packets = phone_stream.packets
            async def diagnostic_packets(*args):
                from contextlib import aclosing
                try:
                    async with aclosing(real_packets(*args)) as source:
                        async for record in source:
                            yield record
                except Exception as exc:
                    print('capture error:', type(exc).__name__, str(exc), file=sys.stderr, flush=True)
                    raise
            phone_stream.packets = diagnostic_packets

        @app.post('/test/revoke')
        async def revoke(x_test_key: str = Header(default='')):
            allowed(x_test_key)
            phone.grant('serial', str(root.resolve()), 60)
            return {'revoked': True}
    else:
        app.state.session_relay = relay_mod.SessionRelay(root)
        from hermes_cli import web_server_profiles
        web_server_profiles._resolve_profile_dir = lambda name: root / 'profiles' / name if name == 'other' else root
        gateways = gateway.split(',')
        async def test_dial(home, subject):
            gateway = gateways[1] if home.name == 'other' else gateways[0]
            # Replace only discovery/control-channel ticket minting; relay, auth gate,
            # dispatcher, phone ticket redemption and both network pipes remain real.
            async with httpx.AsyncClient(trust_env=False) as client:
                r = await client.post(gateway + '/test/ticket', headers={'x-test-key': secret})
                r.raise_for_status()
            ws = await connect(gateway.replace('http:', 'ws:') + '/api/ws?ticket=' + r.json()['ticket'], proxy=None)
            ws.hermes_api_origin = gateway
            return ws
        relay_mod.dial_gateway = test_dial

    sock = socket.socket()
    sock.bind(('127.0.0.1', 0))
    sock.listen(128)
    os.write(ready_fd, (json.dumps({'port': sock.getsockname()[1], 'pid': os.getpid()}) + '\n').encode())
    os.close(ready_fd)
    config = uvicorn.Config(app, log_level='error', access_log=False, lifespan='off')
    await uvicorn.Server(config).serve(sockets=[sock])


class SeparateProcessRelay(unittest.IsolatedAsyncioTestCase):
    async def test_relay(self):
        import httpx
        from websockets.asyncio.client import connect
        from websockets.exceptions import ConnectionClosed, InvalidStatus
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as tmp:
            root = Path(tmp)
            (root / 'config.yaml').write_text('phone_stream:\n  enabled: true\n  serial: serial\n')
            secret = secrets.token_urlsafe(32)
            env = {**{k: os.environ[k] for k in ('PATH', 'TMPDIR', 'LANG', 'LC_ALL') if k in os.environ},
                   'HERMES_HOME': tmp, 'HOME': tmp, 'XDG_CONFIG_HOME': tmp + '/config',
                   'XDG_STATE_HOME': tmp + '/state', 'XDG_CACHE_HOME': tmp + '/cache',
                   'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONPATH': str(Path(__file__).resolve().parents[2])}
            children = []
            def start(role, upstream=''):
                cmd = [sys.executable, str(Path(__file__).resolve()), '--child', role, tmp, secret, upstream]
                log = open(root / (role + '.log'), 'w+')
                p = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=log, text=True)
                p.test_log = log
                children.append(p)
                import select
                if not select.select([p.stdout], [], [], 12)[0]:
                    log.seek(0)
                    self.fail('child did not start: ' + role + '\n' + log.read())
                line = p.stdout.readline()
                if not line:
                    log.seek(0)
                    self.fail(f'child failed: {role}: {log.read()}')
                info = json.loads(line)
                return f"http://127.0.0.1:{info['port']}"
            try:
                gw = start('gateway')
                gw_other = start('gateway', 'other')
                relay = start('relay', gw + ',' + gw_other)
                async with httpx.AsyncClient(trust_env=False, timeout=5) as client:
                    headers = {'x-test-key': secret}
                    async def post(path):
                        r = await client.post(relay + path, headers=headers)
                        r.raise_for_status()
                        return r.json()
                    with self.assertRaises(InvalidStatus):
                        async with connect(relay.replace('http:', 'ws:') + '/api/ws', proxy=None):
                            pass
                    response = await client.get(relay + '/auth/login?provider=stub', follow_redirects=False)
                    self.assertEqual(response.status_code, 302, response.text)
                    response = await client.get(response.headers['location'], follow_redirects=False)
                    self.assertEqual(response.status_code, 302, response.text)
                    async def login_ticket():
                        response = await client.post(relay + '/api/auth/ws-ticket', headers={'Origin': relay})
                        response.raise_for_status()
                        return response.json()['ticket']
                    login = await login_ticket()
                    async with connect(relay.replace('http:', 'ws:') + '/api/ws?ticket=' + login, proxy=None) as real_rpc:
                        await real_rpc.send(json.dumps({'jsonrpc':'2.0', 'id':99, 'method':'phone.observe', 'params':{'serial':'serial'}}))
                        while True:
                            reply = json.loads(await asyncio.wait_for(real_rpc.recv(), 5))
                            if reply.get('id') == 99:
                                self.assertIn('result', reply, reply)
                                break
                        async with await connect(relay.replace('http:', 'ws:') + '/api/phone/ws?phone_ticket=' + reply['result']['ticket'], proxy=None) as real_viewer:
                            self.assertEqual(await asyncio.wait_for(real_viewer.recv(), 5), b'synthetic-phone-frame')
                    # Synthetic browser generation continues to cover legacy local sign-out.
                    login = (await post('/test/ticket'))['ticket']
                    async with connect(relay.replace('http:', 'ws:') + '/api/ws?ticket=' + login, proxy=None) as rpc:
                        async def observe(i):
                            await rpc.send(json.dumps({'jsonrpc':'2.0','id':i,'method':'phone.observe','params':{'serial':'serial'}}))
                            while True:
                                answer = json.loads(await asyncio.wait_for(rpc.recv(), 5))
                                if answer.get('id') == i:
                                    self.assertIn('result', answer, answer)
                                    return answer['result']['ticket']
                        async def viewer(ticket):
                            return await connect(relay.replace('http:', 'ws:') + '/api/phone/ws?phone_ticket=' + ticket, proxy=None)
                        other_login = (await post('/test/ticket'))['ticket']
                        async with connect(relay.replace('http:', 'ws:') + '/api/ws?profile=other&ticket=' + other_login, proxy=None) as other_rpc:
                            await other_rpc.send(json.dumps({'jsonrpc':'2.0', 'id':98, 'method':'phone.observe', 'params':{'serial':'serial'}}))
                            while True:
                                reply = json.loads(await asyncio.wait_for(other_rpc.recv(), 5))
                                if reply.get('id') == 98:
                                    self.assertIn('result', reply, reply)
                                    break
                            # The ticket follows the gateway selected by the profile switch.
                            other_url = relay.replace('http:', 'ws:') + '/api/phone/ws?phone_ticket=' + reply['result']['ticket']
                            async with await connect(other_url, proxy=None) as other_viewer:
                                self.assertEqual(await asyncio.wait_for(other_viewer.recv(), 5), b'synthetic-phone-frame-other')
                        expired = await observe(10)
                        await asyncio.sleep(2.1)  # TTL=1; expiry uses whole seconds and accepts the expiry second
                        expired_view = await viewer(expired)
                        with self.assertRaises(ConnectionClosed) as exc:
                            await asyncio.wait_for(expired_view.recv(), 5)
                        self.assertEqual(exc.exception.rcvd.code, 4401)
                        await expired_view.close()
                        pending = await observe(11)
                        ticket = await observe(1)
                        ws = await viewer(ticket)
                        self.assertEqual(await asyncio.wait_for(ws.recv(), 5), b'synthetic-phone-frame')
                        replay = await viewer(ticket)
                        with self.assertRaises(ConnectionClosed) as exc:
                            await asyncio.wait_for(replay.recv(), 5)
                        self.assertEqual(exc.exception.rcvd.code, 4401)
                        await replay.close()
                        await post('/test/signout')
                        pending_view = await viewer(pending)
                        with self.assertRaises(ConnectionClosed) as exc:
                            await asyncio.wait_for(pending_view.recv(), 5)
                        self.assertEqual(exc.exception.rcvd.code, 4401)
                        await pending_view.close()
                        with self.assertRaises(ConnectionClosed) as exc:
                            while True:
                                await asyncio.wait_for(ws.recv(), 5)
                        self.assertEqual(exc.exception.rcvd.code, 4401)
                        await ws.close()
                    login = (await post('/test/ticket'))['ticket']
                    async with connect(relay.replace('http:', 'ws:') + '/api/ws?ticket=' + login, proxy=None) as rpc:
                        ticket = await observe(2)
                        ws = await viewer(ticket)
                        self.assertEqual(await asyncio.wait_for(ws.recv(), 5), b'synthetic-phone-frame')
                        response = await client.post(gw + '/test/revoke', headers=headers)
                        response.raise_for_status()
                        with self.assertRaises(ConnectionClosed) as exc:
                            while True:
                                await asyncio.wait_for(ws.recv(), 5)
                        self.assertEqual(exc.exception.rcvd.code, 4000)
                        await ws.close()
            finally:
                failed = sys.exc_info()[0] is not None
                for p in children:
                    p.terminate()
                for p in children:
                    try:
                        p.communicate(timeout=10)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.communicate()
                    if failed:
                        p.test_log.seek(0)
                        print(p.test_log.read(), file=sys.stderr)
                    p.test_log.close()


class SlowViewerBounds(unittest.IsolatedAsyncioTestCase):
    async def test_pipe_does_not_read_a_second_frame_while_viewer_blocked(self):
        from hermes_cli.web_server_display_relay import _pipe

        class Upstream:
            close_code = 1000
            close_reason = ''
            def __init__(self):
                self.reads = 0
            def __aiter__(self):
                return self
            async def __anext__(self):
                self.reads += 1
                return b'frame'
            async def close(self, **kwargs):
                pass

        class Viewer:
            def __init__(self):
                self.blocked = asyncio.Event()
                self.disconnect = asyncio.Event()
            async def send_bytes(self, data):
                self.blocked.set()
                await asyncio.Event().wait()
            async def receive(self):
                await self.disconnect.wait()
                return {'type': 'websocket.disconnect', 'code': 1000}

        upstream, viewer = Upstream(), Viewer()
        task = asyncio.create_task(_pipe(viewer, upstream, phone=True))
        try:
            await asyncio.wait_for(viewer.blocked.wait(), 1)
            await asyncio.sleep(.1)
            self.assertEqual(upstream.reads, 1)
            viewer.disconnect.set()
            await asyncio.wait_for(task, 1)
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--child':
        asyncio.run(child(*sys.argv[2:]))
    else:
        unittest.main()
