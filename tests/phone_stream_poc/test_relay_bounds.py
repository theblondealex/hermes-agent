"""Phone relay must never forward input or non-binary/oversized frames."""
import asyncio
import unittest

from hermes_cli.web_server_display_relay import _pipe


class Socket:
    def __init__(self, message=None):
        self.message = message
        self.closed = None
        self.sent = []

    async def receive(self):
        if self.message is not None:
            message, self.message = self.message, None
            return message
        await asyncio.Event().wait()

    async def close(self, **kwargs):
        self.closed = kwargs

    async def send_bytes(self, data):
        self.sent.append(data)


class Upstream:
    def __init__(self, frame=None):
        self.frame = frame
        self.transport = self
        self.aborted = False
        self.sent = []

    def abort(self):
        self.aborted = True

    async def send(self, data):
        self.sent.append(data)

    def __aiter__(self):
        return self

    async def __anext__(self):
        if self.frame is not None:
            frame, self.frame = self.frame, None
            return frame
        await asyncio.Event().wait()


class RelayBoundsTests(unittest.IsolatedAsyncioTestCase):
    async def test_phone_input_never_reaches_upstream(self):
        ws = Socket({'type': 'websocket.receive', 'bytes': b'input'})
        upstream = Upstream()
        await asyncio.wait_for(_pipe(ws, upstream, phone=True), 1)
        self.assertEqual(upstream.sent, [])
        self.assertTrue(upstream.aborted)
        self.assertEqual(ws.closed['code'], 1003)

    async def test_invalid_phone_frames_close(self):
        for frame in ('text', b'', b'x' * (8 * 1024 * 1024 + 29)):
            with self.subTest(size=len(frame)):
                ws, upstream = Socket(), Upstream(frame)
                await asyncio.wait_for(_pipe(ws, upstream, phone=True), 1)
                self.assertEqual(ws.sent, [])
                self.assertTrue(upstream.aborted)
                self.assertEqual(ws.closed['code'], 1003)
