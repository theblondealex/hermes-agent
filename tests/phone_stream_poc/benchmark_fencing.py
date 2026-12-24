"""Isolated synthetic SQLite fence microbenchmark; no device or live state."""
import asyncio
import tempfile
import time
from unittest.mock import patch

from hermes_cli import phone_stream
from hermes_cli.phone_capture import coordinator


async def main():
    with tempfile.TemporaryDirectory() as directory:
        phone = coordinator.Phone(state_dir=directory)
        phone.inventory = lambda: {'serial': 'usb:1-1/transport_id:1'}
        generation = phone.human('serial')['generation']
        with patch.object(coordinator, 'Phone', return_value=phone):
            start = time.perf_counter()
            for _ in range(1000):
                await phone_stream.revalidate_generation('/p', 'serial', generation)
            elapsed = time.perf_counter() - start
        print(f'1000 checks: {elapsed:.3f}s, {elapsed:.3f} ms/check, {1000 / elapsed:.0f} checks/s')


if __name__ == '__main__':
    asyncio.run(main())
