"""Actual loopback HTTP/WebSocket tests. Synthetic frames only; no phone or live services."""
import socket
import threading
import time
import unittest

import httpx
import uvicorn
from websockets.exceptions import ConnectionClosedError
from websockets.sync.client import connect

from hermes_cli.dashboard_auth import ws_tickets
from phone_poc import SyntheticPhone, create_test_app


class NetworkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SyntheticPhone({
            '/profiles/a': {'serial': 'phone-a', 'generation': 1, 'permitted': True,
                            'frames': [b'phone-a-1', b'phone-a-2']},
            '/profiles/b': {'serial': 'phone-b', 'generation': 2, 'permitted': True,
                            'frames': [b'phone-b-1']},
        })
        app = create_test_app({'test-a': '/profiles/a', 'test-b': '/profiles/b'}, cls.source)
        cls.sock = socket.socket()
        cls.sock.bind(('127.0.0.1', 0))
        cls.sock.listen(128)
        cls.port = cls.sock.getsockname()[1]
        cls.server = uvicorn.Server(uvicorn.Config(app, log_level='critical', access_log=False, lifespan='off'))
        cls.thread = threading.Thread(target=cls.server.run, kwargs={'sockets': [cls.sock]}, daemon=True)
        cls.thread.start()
        deadline = time.monotonic() + 5
        while not cls.server.started:
            if not cls.thread.is_alive() or time.monotonic() >= deadline:
                raise RuntimeError('loopback server failed to start')
            time.sleep(.01)
        cls.http = httpx.Client(base_url=f'http://127.0.0.1:{cls.port}', trust_env=False)
        cls.base = f'ws://127.0.0.1:{cls.port}/api/phone/ws'

    @classmethod
    def tearDownClass(cls):
        cls.http.close()
        cls.server.should_exit = True
        cls.thread.join(5)
        cls.sock.close()
        assert not cls.thread.is_alive(), 'server failed to stop'

    def setUp(self):
        ws_tickets._reset_for_tests()
        self.source.reads.clear()
        for state in self.source.profiles.values():
            state['permitted'] = True
        self.source.profiles['/profiles/a']['generation'] = 1
        self.source.profiles['/profiles/a']['frames'] = [b'phone-a-1', b'phone-a-2']

    def observe(self, token='test-a', **body):
        return self.http.post('/api/phone/observe', headers={'Authorization': 'Bearer ' + token},
                              json=body or {'serial': 'phone-a'})

    def dial(self, ticket):
        return connect(self.base + '?phone_ticket=' + ticket, proxy=None, open_timeout=2, close_timeout=2)

    def closed(self, ticket, expected=4401):
        with self.dial(ticket) as ws:
            with self.assertRaises(ConnectionClosedError) as exc:
                ws.recv(timeout=2)
            self.assertEqual(exc.exception.rcvd.code, expected)

    def test_authenticated_stream_and_single_use(self):
        response = self.observe()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers['cache-control'], 'no-store')
        ticket = response.json()['ticket']
        with self.dial(ticket) as ws:
            self.assertEqual(ws.recv(timeout=2), b'phone-a-1')
            self.assertEqual(ws.recv(timeout=2), b'phone-a-2')
        self.closed(ticket)
        self.assertTrue(all(item[0] == '/profiles/a' for item in self.source.reads))

    def test_unauthenticated_wrong_profile_and_arbitrary_path_denied(self):
        self.assertEqual(self.http.post('/api/phone/observe', json={'serial': 'phone-a'}).status_code, 401)
        self.assertEqual(self.observe(token='bad').status_code, 401)
        self.assertEqual(self.observe(token='test-b', serial='phone-a').status_code, 403)
        self.assertEqual(self.observe(serial='phone-a', profile='/profiles/b').status_code, 400)
        self.assertEqual(self.observe(serial='phone-a', socket='/tmp/any').status_code, 400)
        self.closed('not-a-ticket')
        ticket = self.observe().json()['ticket']
        with connect(self.base + '?phone_ticket=' + ticket + '&profile=/profiles/b', proxy=None) as ws:
            with self.assertRaises(ConnectionClosedError) as exc:
                ws.recv(timeout=2)
            self.assertEqual(exc.exception.rcvd.code, 4401)
        self.assertEqual(self.source.reads, [])

    def test_expired_and_wrong_provider(self):
        ticket = self.observe().json()['ticket']
        with ws_tickets._lock:
            _, info = ws_tickets._tickets[ticket]
            ws_tickets._tickets[ticket] = (0, info)
        self.closed(ticket)
        wrong = ws_tickets.mint_ticket(user_id='x', provider='bot-desktop', extra={'hermes_home':'/profiles/a'})
        self.closed(wrong)
        self.assertEqual(self.source.reads, [])

    def test_revocation_and_input_denial(self):
        ticket = self.observe().json()['ticket']
        with self.dial(ticket) as ws:
            self.assertEqual(ws.recv(timeout=2), b'phone-a-1')
            self.source.profiles['/profiles/a']['generation'] += 1
            with self.assertRaises(ConnectionClosedError) as exc:
                while True:
                    ws.recv(timeout=2)
            self.assertEqual(exc.exception.rcvd.code, 4000)
        ticket = self.observe().json()['ticket']
        with self.dial(ticket) as ws:
            ws.recv(timeout=2)
            ws.send(b'input')
            with self.assertRaises(ConnectionClosedError) as exc:
                while True:
                    ws.recv(timeout=2)
            self.assertEqual(exc.exception.rcvd.code, 1003)

    def test_oversized_frame_fails_closed(self):
        self.source.profiles['/profiles/a']['frames'] = [b'x' * 4097]
        self.closed(self.observe().json()['ticket'], 4000)


class RelayNetworkTests(NetworkTests):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        from relay_poc import create_test_relay
        cls.gateway_http = cls.http
        cls.gateway_server, cls.gateway_thread, cls.gateway_sock = cls.server, cls.thread, cls.sock
        gateway_origin = f'http://127.0.0.1:{cls.port}'
        app = create_test_relay(gateway_origin)
        cls.relay_app = app
        cls.sock = socket.socket()
        cls.sock.bind(('127.0.0.1', 0))
        cls.sock.listen(128)
        cls.port = cls.sock.getsockname()[1]
        cls.server = uvicorn.Server(uvicorn.Config(app, log_level='critical', access_log=False, lifespan='off'))
        cls.thread = threading.Thread(target=cls.server.run, kwargs={'sockets': [cls.sock]}, daemon=True)
        cls.thread.start()
        deadline = time.monotonic() + 5
        while not cls.server.started:
            if not cls.thread.is_alive() or time.monotonic() >= deadline:
                raise RuntimeError('loopback relay failed to start')
            time.sleep(.01)
        cls.http = httpx.Client(base_url=f'http://127.0.0.1:{cls.port}', trust_env=False)
        cls.base = f'ws://127.0.0.1:{cls.port}/api/phone/ws'

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        cls.gateway_http.close()
        cls.gateway_server.should_exit = True
        cls.gateway_thread.join(5)
        cls.gateway_sock.close()
        assert not cls.gateway_thread.is_alive(), 'gateway failed to stop'

    def test_relay_admission_expiry_and_fixed_upstream(self):
        from relay_poc import create_test_relay
        with self.assertRaises(ValueError):
            create_test_relay('http://example.com:9000')
        with self.assertRaises(ValueError):
            create_test_relay('http://127.0.0.1:9000/arbitrary')
        ticket = self.observe().json()['ticket']
        self.relay_app.state.admissions[ticket] = 0
        self.closed(ticket)
        self.assertEqual(self.source.reads, [])

    def test_relay_only_accepts_its_observed_admissions(self):
        # A real gateway ticket is still not relay-authorized unless that relay observed its mint.
        response = self.gateway_http.post('/api/phone/observe',
            headers={'Authorization': 'Bearer test-a'}, json={'serial': 'phone-a'})
        self.assertEqual(response.status_code, 200)
        self.closed(response.json()['ticket'])
        self.assertEqual(self.source.reads, [])


if __name__ == '__main__':
    unittest.main()
