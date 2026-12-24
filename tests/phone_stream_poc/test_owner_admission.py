"""Owner admission against the real dispatcher and real coordinator with fake USB."""
import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from hermes_cli import phone_stream
from hermes_cli.dashboard_auth import ws_tickets
from tui_gateway import server
from tui_gateway.transport import bind_transport, reset_transport


class OwnerAdmissionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.profile = str(self.root.resolve())
        core = phone_stream._core()
        self.phone = core.Phone(state_dir=self.root / 'state')
        self.phone.inventory = lambda: {'serial': 'usb:1-1/transport_id:1'}
        self.core_patch = patch.object(phone_stream, '_core', return_value=SimpleNamespace(Phone=lambda: self.phone, SERIAL=core.SERIAL))
        self.core_patch.start()
        self.addCleanup(self.core_patch.stop)
        self.root_patch = patch('hermes_constants.get_default_hermes_root', return_value=self.root)
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)
        self.trust = patch.object(phone_stream, 'TRUSTED_PROFILE_ADMISSION', True)
        self.trust.start()
        self.addCleanup(self.trust.stop)
        self.scope = patch('hermes_constants.get_hermes_home', return_value=self.root)
        self.scope.start()
        self.addCleanup(self.scope.stop)
        self.phone.human('serial')
        ws_tickets._reset_for_tests()
        self.addCleanup(ws_tickets._reset_for_tests)

    def config(self, text):
        (self.root / 'config.yaml').write_text(text)

    def request(self, identity, serial='serial'):
        token = bind_transport(SimpleNamespace(auth_identity=identity, ws=None))
        try:
            return server.handle_request({'jsonrpc': '2.0', 'id': 1, 'method': 'phone.observe', 'params': {'serial': serial}})
        finally:
            reset_transport(token)

    def test_actual_authenticated_socket(self):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient
        from starlette.websockets import WebSocketDisconnect
        from hermes_cli import mcp_startup, web_server
        from hermes_cli.web_routers import chat_ws, display
        from tui_gateway import ws as gateway_ws
        self.config('phone_stream:\n  enabled: true\n  serial: serial\n')
        app = FastAPI()
        app.include_router(chat_ws.router)
        app.include_router(display.router)
        async def packets(profile, serial, generation):
            await phone_stream.revalidate(profile, serial, generation)
            yield b'frame'
            await asyncio.Event().wait()
        login = ws_tickets.mint_ticket(user_id='owner', provider='basic')
        with patch.object(web_server.app.state, 'auth_required', True, create=True), \
             patch.object(mcp_startup, 'start_deferred_mcp_discovery_now'), \
             patch.object(gateway_ws, '_note_dashboard_client_activity'), \
             patch.object(phone_stream, 'packets', packets), TestClient(app) as client:
            with self.assertRaises(WebSocketDisconnect):
                with client.websocket_connect('/api/ws'):
                    pass
            with client.websocket_connect('/api/ws?ticket=' + login) as rpc:
                rpc.send_json({'jsonrpc': '2.0', 'id': 17, 'method': 'phone.observe', 'params': {'serial': 'serial'}})
                for _ in range(10):
                    reply = rpc.receive_json()
                    if reply.get('id') == 17:
                        break
                self.assertIn('result', reply, reply)
                with client.websocket_connect('/api/phone/ws?phone_ticket=' + reply['result']['ticket']) as viewer:
                    self.assertEqual(viewer.receive_bytes(), b'frame')
                    viewer.send_text('input')
                    with self.assertRaises(WebSocketDisconnect):
                        viewer.receive_bytes()

    async def test_owner_opt_in_scope_and_one_use(self):
        owner = {'user_id': 'owner', 'provider': 'basic'}
        self.config('{}')
        self.assertIn('error', self.request(owner))
        self.config('phone_stream:\n  enabled: true\n  serial: serial\n')
        self.assertIn('error', self.request(None))
        self.assertIn('error', self.request({'user_id': 'server-internal', 'provider': 'server-internal'}))
        self.assertIn('error', self.request({'user_id': 'other', 'provider': 'local',
                                             'profile_id': '/other', 'instance_id': 'x', 'capabilities': []}))
        self.assertIn('error', self.request(owner, 'other'))
        response = self.request(owner)
        self.assertIn('result', response, response)
        ticket = response['result']['ticket']
        info = ws_tickets.consume_ticket(ticket)
        self.assertEqual((info['provider'], info['serial'], info['generation']), ('phone-stream', 'serial', 1))
        with self.assertRaises(ws_tickets.TicketInvalid):
            ws_tickets.consume_ticket(ticket)
        await phone_stream.revalidate(self.profile, 'serial', info['generation'])
        self.phone.grant('serial', self.profile, 60)
        with self.assertRaises(PermissionError):
            await phone_stream.revalidate(self.profile, 'serial', info['generation'])
        new = self.request(owner)
        self.assertIn('result', new, new)
        agent = ws_tickets.consume_ticket(new['result']['ticket'])
        await phone_stream.revalidate(self.profile, 'serial', agent['generation'])
        self.config('phone_stream:\n  enabled: false\n  serial: serial\n')
        with self.assertRaises(PermissionError):
            await phone_stream.revalidate(self.profile, 'serial', agent['generation'])
