import socket
import struct
import time
import unittest
from unittest.mock import patch
from hermes_cli.phone_capture.scrcpy_source import CONFIG, KEY, MAX_PACKET, ScrcpySource, read_packet


class ProtocolTests(unittest.TestCase):
    def parse(self, data):
        a, b = socket.socketpair()
        try:
            a.sendall(data)
            a.shutdown(socket.SHUT_WR)
            return read_packet(b, time.monotonic() + 1)
        finally:
            a.close()
            b.close()

    def test_session_and_rotation(self):
        for w, h in [(720, 1280), (1280, 720)]:
            p = self.parse(struct.pack('>III', 0x80000000, w, h))
            self.assertEqual((p.kind, p.width, p.height), ('session', w, h))

    def test_packets(self):
        for flags, kind in [(CONFIG, 'config'), (KEY | 123, 'key'), (456, 'delta')]:
            p = self.parse(struct.pack('>QI', flags, 3) + b'abc')
            self.assertEqual((p.kind, p.data), (kind, b'abc'))
        self.assertEqual(self.parse(struct.pack('>QI', KEY | 123, 1) + b'x').pts_us, 123)

    def test_invalid(self):
        for data in [struct.pack('>QI', 0, MAX_PACKET + 1),
                     struct.pack('>QI', 0, 0),
                     struct.pack('>QI', KEY | CONFIG, 1),
                     struct.pack('>III', 0x80000000, 0, 1)]:
            with self.assertRaises(ValueError):
                self.parse(data)
        with self.assertRaises(EOFError):
            self.parse(struct.pack('>QI', 0, 5) + b'x')

    def test_bounds_and_injection(self):
        for kwargs in [{'seconds': 61}, {'max_size': 50}, {'max_fps': 61},
                       {'bitrate': 99999}, {'encoder': 'x;id'}, {'seconds': 1.5}]:
            with self.assertRaises(ValueError):
                ScrcpySource('serial', **kwargs)

    def test_cleanup_on_push_failure(self):
        source = ScrcpySource('serial')
        calls = []
        def adb(*args, **kwargs):
            calls.append(args)
            if args[0] == 'push':
                raise RuntimeError('failed push')
        with patch.object(source, 'adb', side_effect=adb):
            with self.assertRaises(RuntimeError):
                source.__enter__()
        self.assertEqual([x[0] for x in calls], ['push', 'shell'])
        self.assertEqual(calls[-1][-1], source.path)

    def test_deadline(self):
        a, b = socket.socketpair()
        try:
            with self.assertRaises(TimeoutError):
                read_packet(b, time.monotonic() + 0.01)
        finally:
            a.close()
            b.close()


if __name__ == '__main__':
    unittest.main()
