"""Tests of actual Hermes dispatcher, auth gate, route and relay admission machinery."""
import asyncio
import json
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from hermes_cli.dashboard_auth import ws_tickets


class CoreIntegration(unittest.TestCase):
    def setUp(self):
        from hermes_cli import web_server
        from hermes_cli import phone_stream
        self.web_server = web_server
        self.phone = phone_stream
        ws_tickets._reset_for_tests()
        self.saved = {k: getattr(web_server.app.state, k, None) for k in ('auth_required', 'bound_host')}
        web_server.app.state.auth_required = True
        web_server.app.state.bound_host = None
        self.client = TestClient(web_server.app)
        self.admit = patch.object(phone_stream, 'admit', side_effect=self._admit)
        self.admit.start()
        # These transport-focused legacy tests use synthetic identities; owner
        # admission is exercised without this patch in test_owner_admission.
        self.owner = patch.object(phone_stream, 'require_owner')
        self.owner.start()
        self.trusted = patch.object(phone_stream, 'TRUSTED_PROFILE_ADMISSION', True)
        self.trusted.start()
        async def revalidate(profile, serial, generation):
            if generation != self.generation:
                raise PermissionError('changed')
        self.validation = patch.object(phone_stream, 'revalidate_generation', revalidate)
        self.validation.start()
        self.generation = 7
        self.seen = []
        async def packets(profile, serial, generation):
            while True:
                self.seen.append((profile, serial, generation))
                if generation != self.generation:
                    raise PermissionError('changed')
                await asyncio.sleep(.01)
                yield b'synthetic-phone-frame'
        self.frames = patch.object(phone_stream, 'packets', packets)
        self.frames.start()

    def tearDown(self):
        self.client.close()
        self.frames.stop()
        self.validation.stop()
        self.trusted.stop()
        self.admit.stop()
        self.owner.stop()
        for key, value in self.saved.items():
            setattr(self.web_server.app.state, key, value)
        ws_tickets._reset_for_tests()

    def _admit(self, profile, serial):
        if serial != 'phone-a':
            raise PermissionError('wrong phone')
        return self.generation

    def test_authenticated_gateway_socket_mints_phone_ticket(self):
        from hermes_cli import mcp_startup
        from tui_gateway import ws as gateway_ws
        login = ws_tickets.mint_ticket(user_id='test-user', provider='test')
        from fastapi import FastAPI
        from hermes_cli.web_routers import chat_ws, display
        app = FastAPI()
        app.include_router(chat_ws.router)
        app.include_router(display.router)
        with patch.object(mcp_startup, 'start_deferred_mcp_discovery_now'), \
             patch.object(gateway_ws, '_note_dashboard_client_activity'), TestClient(app) as client:
            with client.websocket_connect('/api/ws?ticket=' + login) as rpc:
                rpc.send_json({'jsonrpc':'2.0', 'id':97, 'method':'phone.observe',
                               'params': {'serial':'phone-a'}})
                for _ in range(10):
                    response = rpc.receive_json()
                    if response.get('id') == 97:
                        break
                self.assertIn('result', response, response)
                ticket = response['result']['ticket']
                with client.websocket_connect('/api/phone/ws?phone_ticket=' + ticket) as viewer:
                    self.assertEqual(viewer.receive_bytes(), b'synthetic-phone-frame')
                    viewer.send_bytes(b'not permitted')
                    with self.assertRaises(WebSocketDisconnect):
                        viewer.receive_bytes()

    def test_dispatch_rpc_and_ticket_scope(self):
        from tui_gateway import server
        from hermes_constants import get_hermes_home
        result = server.handle_request({'jsonrpc': '2.0', 'id': 1, 'method': 'phone.observe',
                                        'params': {'serial': 'phone-a'}})
        self.assertIn('result', result, result)
        self.assertEqual(result['result']['path'], '/api/phone/ws')
        info = ws_tickets.consume_ticket(result['result']['ticket'])
        self.assertEqual((info['provider'], info['hermes_home'], info['serial'], info['generation']),
                         ('phone-stream', str(get_hermes_home()), 'phone-a', 7))
        bad = server.handle_request({'jsonrpc': '2.0', 'id': 2, 'method': 'phone.observe',
                                     'params': {'serial': 'phone-b'}})
        self.assertIn('error', bad)

    def test_route_redeems_single_use_and_fences_generation(self):
        ticket = ws_tickets.mint_ticket(user_id='phone-viewer', provider='phone-stream',
            extra={'hermes_home': '/profile/a', 'serial': 'phone-a', 'generation': 7})
        with self.client.websocket_connect('/api/phone/ws?phone_ticket=' + ticket) as ws:
            self.assertEqual(ws.receive_bytes(), b'synthetic-phone-frame')
            self.generation = 8
            with self.assertRaises(WebSocketDisconnect) as exc:
                while True:
                    ws.receive_bytes()
            self.assertEqual(exc.exception.code, 4000)
        with self.client.websocket_connect('/api/phone/ws?phone_ticket=' + ticket) as ws:
            with self.assertRaises(WebSocketDisconnect) as exc:
                ws.receive_bytes()
            self.assertEqual(exc.exception.code, 4401)
        self.assertTrue(all(x[0] == '/profile/a' for x in self.seen))

    def test_profile_scope_and_expired_ticket(self):
        import tempfile
        from pathlib import Path
        from tui_gateway import server
        with tempfile.TemporaryDirectory() as root:
            profile = str(Path(root) / 'named')
            Path(profile).mkdir()
            def admit(profile_home, serial):
                if profile_home != profile or serial != 'phone-b':
                    raise PermissionError('wrong profile')
                return 23
            with patch.object(server, '_profile_home', return_value=profile), \
                 patch.object(self.phone, 'admit', side_effect=admit):
                answer = server.handle_request({'jsonrpc':'2.0', 'id':4, 'method':'phone.observe',
                                                'params':{'profile':'named','serial':'phone-b'}})
                self.assertIn('result', answer, answer)
                ticket = answer['result']['ticket']
                with ws_tickets._lock:
                    _, info = ws_tickets._tickets[ticket]
                    self.assertEqual((info['hermes_home'], info['serial'], info['generation']),
                                     (profile, 'phone-b', 23))
                    ws_tickets._tickets[ticket] = (0, info)
                with self.client.websocket_connect('/api/phone/ws?phone_ticket=' + ticket) as viewer:
                    with self.assertRaises(WebSocketDisconnect) as exc:
                        viewer.receive_bytes()
                    self.assertEqual(exc.exception.code, 4401)

    def test_unauthenticated_actual_gateway_upgrade(self):
        with self.assertRaises(WebSocketDisconnect):
            with self.client.websocket_connect('/api/ws'):
                pass
        with self.client.websocket_connect('/api/phone/ws?phone_ticket=invalid') as viewer:
            with self.assertRaises(WebSocketDisconnect) as exc:
                viewer.receive_bytes()
            self.assertEqual(exc.exception.code, 4401)

    def test_real_gateway_auth_rejects_missing_and_phone_ticket(self):
        # Real Hermes auth gate, exercised with a one-use ticket, not a fake OAuth provider.
        from hermes_cli import web_server_chat
        from types import SimpleNamespace
        def socket(ticket):
            return SimpleNamespace(query_params={'ticket': ticket} if ticket else {}, headers={},
                client=SimpleNamespace(host='203.0.113.1'), url=SimpleNamespace(path='/api/ws'))
        self.assertIsNotNone(web_server_chat._ws_auth_reason(socket(''))[0])
        ticket = ws_tickets.mint_ticket(user_id='phone-viewer', provider='phone-stream',
                                        extra={'hermes_home': '/profile/a', 'serial': 'phone-a', 'generation': 7})
        self.assertEqual(web_server_chat._ws_auth_reason(socket(ticket))[0], 'ticket_invalid')

    def test_actual_session_relay_over_tcp(self):
        import threading
        from pathlib import Path
        from fastapi import FastAPI
        from websockets.sync.server import serve
        from websockets.asyncio.client import connect
        from hermes_cli import web_server_session_relay as relay_module
        from hermes_cli.web_routers import chat_ws, display

        requests = []
        issued = set()
        def upstream(conn):
            requests.append(conn.request.path)
            if conn.request.path.startswith('/api/phone/ws?'):
                from urllib.parse import parse_qs, urlsplit
                ticket = parse_qs(urlsplit(conn.request.path).query).get('phone_ticket', [''])[0]
                if ticket not in issued:
                    conn.close(code=4401, reason='invalid ticket')
                    return
                issued.remove(ticket)
                conn.send(b'relayed-synthetic-frame')
                try:
                    conn.recv(timeout=2)
                except Exception:
                    pass
                return
            for raw in conn:
                req = json.loads(raw)
                issued.add('gateway-phone-ticket')
                conn.send(json.dumps({'jsonrpc': '2.0', 'id': req['id'],
                    'result': {'ticket': 'gateway-phone-ticket', 'path': '/api/phone/ws'}}))

        upstream_server = serve(upstream, '127.0.0.1', 0)
        port = upstream_server.socket.getsockname()[1]
        thread = threading.Thread(target=upstream_server.serve_forever, daemon=True)
        thread.start()
        relay = relay_module.SessionRelay(Path('/profile/a'))
        app = FastAPI()
        app.state.session_relay = relay
        app.include_router(chat_ws.router)
        app.include_router(display.router)
        async def dial(ws, home, subject):
            gateway = await connect(f'ws://127.0.0.1:{port}/api/ws', proxy=None)
            gateway.hermes_api_origin = f'http://127.0.0.1:{port}'
            return gateway, [], None
        credential = ws_tickets.mint_ticket(user_id='test-user', provider='test')
        try:
            with patch.object(relay_module, '_dial_with_client_watch', dial):
                with TestClient(app) as client:
                    with self.assertRaises(WebSocketDisconnect):
                        with client.websocket_connect('/api/ws'):
                            pass
                    with client.websocket_connect('/api/phone/ws?phone_ticket=forged') as bad:
                        with self.assertRaises(WebSocketDisconnect) as exc:
                            bad.receive_bytes()
                        self.assertEqual(exc.exception.code, 4401)
                    with client.websocket_connect('/api/ws?ticket=' + credential) as rpc:
                        rpc.send_json({'jsonrpc':'2.0','id':91,'method':'phone.observe','params':{'serial':'phone-a'}})
                        result = rpc.receive_json()
                        self.assertEqual(result['result']['ticket'], 'gateway-phone-ticket')
                        with client.websocket_connect('/api/phone/ws?phone_ticket=gateway-phone-ticket') as view:
                            self.assertEqual(view.receive_bytes(), b'relayed-synthetic-frame')
                        with client.websocket_connect('/api/phone/ws?phone_ticket=gateway-phone-ticket') as replay:
                            with self.assertRaises(WebSocketDisconnect) as exc:
                                replay.receive_bytes()
                            self.assertEqual(exc.exception.code, 4401)
            self.assertTrue(any(path.startswith('/api/phone/ws?phone_ticket=') for path in requests))
        finally:
            upstream_server.shutdown()
            thread.join(5)

    def test_real_relay_watch_is_method_and_path_specific(self):
        from hermes_cli.web_server_session_relay import SessionRelay
        from pathlib import Path
        relay = SessionRelay(Path('/profile/a'))
        watch = relay.phone_admissions.watch('http://127.0.0.1:4567', None)
        watch.request(json.dumps({'jsonrpc':'2.0', 'id':1, 'method':'phone.observe'}))
        watch.reply(json.dumps({'jsonrpc':'2.0', 'id':1, 'result':{'ticket':'abc','path':'/api/phone/ws'}}))
        self.assertEqual(relay.phone_admissions.get('abc').api_origin, 'http://127.0.0.1:4567')
        self.assertIsNone(relay.display_admissions.get('abc'))
        watch.request(json.dumps({'id':2,'method':'phone.observe'}))
        watch.reply(json.dumps({'id':2,'result':{'ticket':'no','path':'/api/display/ws'}}))
        self.assertIsNone(relay.phone_admissions.get('no'))
