"""Opt-in authorized USB test; fake grant is confined to this test process."""
import os
import struct
import subprocess
import unittest
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from hermes_cli import phone_stream
from hermes_cli.dashboard_auth import ws_tickets
from hermes_cli.web_routers import chat_ws, display


@unittest.skipUnless(os.environ.get('PHONE_STREAM_TEST_SERIAL'), 'explicit USB capture opt-in required')
class RealScrcpyTest(unittest.TestCase):
    def test_authenticated_route_decodes_usb_video(self):
        serial = os.environ['PHONE_STREAM_TEST_SERIAL']
        from hermes_cli import web_server
        app = FastAPI()
        app.include_router(chat_ws.router)
        app.include_router(display.router)
        async def grant(profile, selected, generation):
            if selected != serial or generation != 7:
                raise PermissionError('test grant mismatch')
        def admit(profile, selected):
            if selected != serial:
                raise PermissionError('test grant mismatch')
            return 7
        from hermes_cli import mcp_startup
        from tui_gateway import ws as gateway_ws
        login = ws_tickets.mint_ticket(user_id='local-test', provider='test')
        with patch.object(web_server.app.state, 'auth_required', True, create=True), \
             patch.object(web_server.app.state, 'bound_host', None, create=True), \
             patch.object(phone_stream, 'TRUSTED_PROFILE_ADMISSION', True), \
             patch.object(phone_stream, '_SCRCPY_ENCODER', os.environ.get('PHONE_STREAM_TEST_ENCODER')), \
             patch.object(phone_stream, 'admit', admit), \
             patch.object(phone_stream, 'revalidate', grant), \
             patch.object(phone_stream, 'revalidate_generation', grant), \
             patch.object(mcp_startup, 'start_deferred_mcp_discovery_now'), \
             patch.object(gateway_ws, '_note_dashboard_client_activity'), TestClient(app) as client:
            with client.websocket_connect('/api/phone/ws?phone_ticket=invalid') as bad:
                with self.assertRaises(WebSocketDisconnect):
                    bad.receive_bytes()
            with client.websocket_connect('/api/ws?ticket=' + login) as rpc:
                rpc.send_json({'jsonrpc': '2.0', 'id': 97, 'method': 'phone.observe', 'params': {'serial': serial}})
                for _ in range(10):
                    response = rpc.receive_json()
                    if response.get('id') == 97:
                        break
                self.assertIn('result', response, response)
                ticket = response['result']['ticket']
                config = b''
                with client.websocket_connect('/api/phone/ws?phone_ticket=' + ticket) as viewer:
                    for _ in range(100):
                        record = viewer.receive_bytes()
                        magic, kind, pts, width, height, length = struct.unpack('>4sB3xQIII', record[:28])
                        self.assertEqual((magic, len(record) - 28), (b'HPS1', length))
                        if kind == 1:
                            self.assertGreater(width * height, 0)
                        elif kind == 2:
                            config = record[28:]
                        elif kind == 3:
                            self.assertTrue(config)
                            stream = config + record[28:]
                            break
                    else:
                        self.fail('no keyframe')
                    viewer.send_bytes(b'not permitted')
                    with self.assertRaises(WebSocketDisconnect):
                        while True:
                            viewer.receive_bytes()
                decoded = subprocess.run(['ffmpeg', '-v', 'error', '-f', 'h264', '-i', 'pipe:0',
                    '-f', 'framemd5', 'pipe:1'], input=stream, capture_output=True, timeout=10, check=True)
                frames = [line for line in decoded.stdout.splitlines() if line and not line.startswith(b'#')]
                self.assertTrue(frames, decoded.stderr.decode(errors='replace'))
                print('USB HPS1 received and decoded frames:', len(frames))
