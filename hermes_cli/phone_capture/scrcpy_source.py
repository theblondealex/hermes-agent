#!/usr/bin/env python3
"""Bounded, view-only scrcpy 5.2 H.264 packet source (no host listener)."""
import dataclasses
import re
import secrets
import select
import socket
import struct
import subprocess
import time
from pathlib import Path

ADB = 'adb'
SERVER = Path(__file__).resolve().parent / 'scrcpy-server'
MAX_PACKET = 8 * 1024 * 1024
SESSION, CONFIG, KEY = 1 << 63, 1 << 62, 1 << 61


@dataclasses.dataclass(frozen=True)
class Packet:
    kind: str  # session, config, key, delta
    data: bytes = b''
    pts_us: int = 0
    width: int = 0
    height: int = 0
    received_ns: int = 0  # host monotonic; not comparable to device PTS


def read_exact(sock, count, deadline, poll=None):
    data = bytearray()
    while len(data) < count:
        if poll is not None:
            poll()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('capture deadline reached')
        sock.settimeout(min(remaining, 1) if poll is not None else remaining)
        try:
            part = sock.recv(min(count - len(data), 65536))
        except socket.timeout as exc:
            if poll is not None:
                continue
            raise TimeoutError('capture deadline reached') from exc
        if not part:
            raise EOFError('truncated scrcpy stream')
        data.extend(part)
    return bytes(data)


def read_packet(sock, deadline, poll=None):
    header = read_exact(sock, 12, deadline, poll)
    flags, size = struct.unpack('>QI', header)
    if flags & SESSION:
        tag, width, height = struct.unpack('>III', header)
        if tag & ~0x80000001 or not (0 < width <= 8192 and 0 < height <= 8192):
            raise ValueError('invalid session header')
        return Packet('session', width=width, height=height, received_ns=time.monotonic_ns())
    if not 0 < size <= MAX_PACKET:
        raise ValueError('invalid packet length')
    if flags & CONFIG and flags & KEY:
        raise ValueError('invalid packet flags')
    data = read_exact(sock, size, deadline, poll)
    kind = 'config' if flags & CONFIG else 'key' if flags & KEY else 'delta'
    return Packet(kind, data, flags & (KEY - 1), received_ns=time.monotonic_ns())


def adb_request(sock, command, deadline, poll=None):
    encoded = command.encode('utf-8')
    if len(encoded) > 0xffff:
        raise ValueError('ADB request too long')
    sock.settimeout(max(0.001, deadline - time.monotonic()))
    sock.sendall(f'{len(encoded):04x}'.encode() + encoded)
    status = read_exact(sock, 4, deadline, poll)
    if status == b'FAIL':
        length = int(read_exact(sock, 4, deadline, poll), 16)
        raise ConnectionError(read_exact(sock, length, deadline, poll).decode(errors='replace'))
    if status != b'OKAY':
        raise ConnectionError('unexpected ADB response')


class ScrcpySource:
    """Use as a context manager; packets() blocks until deadline, without buffering frames.

    Requires an already-running local adb server and an authorized device. No adb
    forward/reverse is created. Only one consumer may iterate the source.
    """
    def __init__(self, serial, seconds=15, max_size=720, max_fps=30, bitrate=2_000_000, encoder=None, stop_event=None):
        if not serial or '\x00' in serial or '\n' in serial:
            raise ValueError('invalid serial')
        if not ((seconds is None or type(seconds) is int and 1 <= seconds <= 60) and 128 <= max_size <= 1920 and
                1 <= max_fps <= 60 and 100_000 <= bitrate <= 8_000_000):
            raise ValueError('capture settings outside safe bounds')
        if any(type(v) is not int for v in (max_size, max_fps, bitrate)):
            raise ValueError('capture settings must be integers')
        if encoder is not None and not re.fullmatch(r'[A-Za-z0-9._-]{1,100}', encoder):
            raise ValueError('invalid encoder name')
        self.encoder = encoder
        self.serial, self.seconds = serial, seconds
        self.max_size, self.max_fps, self.bitrate = max_size, max_fps, bitrate
        self.scid = f'{secrets.randbelow(0x80000000):08x}'
        self.path = f'/data/local/tmp/hermes-scrcpy-{self.scid}.jar'
        self.proc = self.sock = None
        self.pushed = False
        self.stop_event = stop_event
        self.cleanup_verified = False
        self._termination_uncertain = False
        self._socket_close_error = None

    def _poll(self):
        if self.stop_event is not None and self.stop_event.is_set():
            raise InterruptedError('capture stopped')
        if self.proc is not None and self.proc.poll() is not None:
            raise EOFError('scrcpy child exited')

    def adb(self, *args, timeout=5, check=True):
        return subprocess.run([ADB, '-s', self.serial, *args], stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=timeout, check=check)

    def __enter__(self):
        self.deadline = time.monotonic() + (self.seconds or 15)
        try:
            self._poll()
            # Mark before push so an interrupted push also gets removed.
            self.pushed = True
            self.adb('push', str(SERVER), self.path, timeout=min(10, self.seconds or 15))
            self._poll()
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('capture deadline reached during push')
            # Finite diagnostic captures retain a device-side timeout fallback.
            limit = f'timeout {int(remaining) + 5} ' if self.seconds is not None else ''
            command = (f"trap 'rm -f {self.path}' EXIT; "
                       f'CLASSPATH={self.path} {limit}'
                       f'app_process / com.genymobile.scrcpy.Server 5.2 scid={self.scid} '
                       f'tunnel_forward=true video=true audio=false control=false '
                       f'clipboard_autosync=false power_on=false cleanup=false '
                       f'send_device_meta=false send_dummy_byte=false '
                       f'video_codec=h264 max_size={self.max_size} max_fps={self.max_fps} '
                       f'video_bit_rate={self.bitrate}')
            if self.encoder:
                command += f' video_encoder={self.encoder}'
            self.proc = subprocess.Popen([ADB, '-s', self.serial, 'shell', command],
                                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL)
            last_error = None
            while time.monotonic() < self.deadline:
                self._poll()
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    s.settimeout(min(1, max(0.001, self.deadline - time.monotonic())))
                    s.connect(('127.0.0.1', 5037))
                    adb_request(s, 'host:transport:' + self.serial, self.deadline, self._poll)
                    adb_request(s, 'localabstract:scrcpy_' + self.scid, self.deadline, self._poll)
                    self.sock = s
                    break
                except InterruptedError:
                    s.close()
                    raise
                except (OSError, EOFError) as exc:
                    last_error = exc
                    s.close()
                    time.sleep(min(0.1, max(0, self.deadline - time.monotonic())))
            if self.sock is None:
                raise TimeoutError(f'could not connect to scrcpy: {last_error}')
            if read_exact(self.sock, 4, self.deadline, self._poll) != b'h264':
                raise ValueError('server did not send H.264 codec ID')
            return self
        except BaseException:
            self.close()
            raise

    def packets(self):
        if self.sock is None:
            raise RuntimeError('source is not open')
        first = True
        while self.seconds is None or time.monotonic() < self.deadline:
            if self.seconds is None:
                self._poll()
                if not select.select([self.sock], [], [], 1)[0]:
                    yield None  # idle heartbeat; partial packets remain deadline-bounded
                    continue
            try:
                packet = read_packet(self.sock, time.monotonic() + 10 if self.seconds is None else self.deadline,
                                     self._poll if self.seconds is None else None)
            except TimeoutError:
                if self.seconds is None:
                    raise
                return
            if first and packet.kind != 'session':
                raise ValueError('missing initial session')
            first = False
            yield packet

    def close(self):
        self.cleanup_verified = False
        error = self._socket_close_error
        if self.sock:
            try:
                self.sock.close()
            except OSError as exc:
                self._socket_close_error = error = exc
            finally:
                self.sock = None
        if self.proc:
            try:
                try:
                    self.proc.wait(timeout=3)
                    if self.proc.returncode != 0:
                        self._termination_uncertain = True
                except subprocess.TimeoutExpired:
                    self._termination_uncertain = True
                    self.proc.terminate()
                    try:
                        self.proc.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        self.proc.kill()
                        self.proc.wait(timeout=1)
            except (OSError, subprocess.TimeoutExpired) as exc:
                self._termination_uncertain = True
                error = error or exc
            else:
                self.proc = None
        if self.pushed:
            try:
                # Random path contains only our generated hexadecimal session id.
                self.adb('shell', 'rm', '-f', self.path, timeout=5)
                self.pushed = False
            except (OSError, subprocess.SubprocessError) as exc:
                error = error or exc
        # A process listing cannot rule out an ADB request still starting remotely.
        # Once the local shell fails or is forced down, retain the marker permanently.
        if self._termination_uncertain:
            raise RuntimeError('scrcpy remote termination not confirmed') from error
        if error:
            raise error
        self.cleanup_verified = True

    def __exit__(self, *args):
        self.close()
