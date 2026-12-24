import multiprocessing as mp
import sqlite3
from dataclasses import replace

import pytest

from hermes_cli.phone_grants.consent import LeaseIdentity, OwnerConsent


def _consume(directory, lease, token, barrier, output):
    store = OwnerConsent(directory, 'owner', lease.profile, lambda serial: lease)
    barrier.wait(20)
    output.put(store.consume('owner', lease, token))


def test_consent_scope_expiry_and_revocation(tmp_path):
    profile = tmp_path / 'profile'
    profile.mkdir()
    authority = tmp_path / 'authority'
    authority.mkdir(mode=0o700)
    now = [100.0]
    lease = LeaseIdentity(str(profile), 'serial', 7, 'boot', 'usb/transport_id:1')
    current = [lease]
    store = OwnerConsent(str(authority), 'owner', str(profile), lambda serial: current[0], clock=lambda: now[0])
    with pytest.raises(PermissionError):
        store.issue('intruder', lease, 10)
    other = tmp_path / 'other'
    other.mkdir()
    with pytest.raises(PermissionError):
        store.issue('owner', replace(lease, profile=str(other)), 10)
    issued = store.issue('owner', lease, 10)
    assert issued.value not in repr(issued)
    with sqlite3.connect(authority / 'phone-grants.sqlite3') as db:
        assert issued.value.encode() not in repr(db.execute('SELECT * FROM owner_consent_v1').fetchall()).encode()
    assert not store.active('owner', lease, issued.value)
    assert store.consume('owner', lease, issued.value)
    assert not store.consume('owner', lease, issued.value)
    assert store.active('owner', lease, issued.value)
    for change in ({'generation': 8}, {'serial': 'other'}, {'boot': 'new'}, {'transport': 'usb/transport_id:2'}):
        changed = replace(lease, **change)
        current[0] = changed
        assert not store.active('owner', changed, issued.value)
    current[0] = lease
    assert store.revoke_token('owner', issued.value)
    assert not store.active('owner', lease, issued.value)
    second = store.issue('owner', lease, 10)
    now[0] = 110
    assert not store.consume('owner', lease, second.value)
    current[0] = replace(lease, generation=8)
    with pytest.raises(PermissionError):
        store.issue('owner', lease, 10)


def test_cross_process_consume_is_once(tmp_path):
    profile = tmp_path / 'profile'
    profile.mkdir()
    authority = tmp_path / 'authority'
    authority.mkdir(mode=0o700)
    lease = LeaseIdentity(str(profile), 'serial', 7, 'boot', 'usb/transport_id:1')
    store = OwnerConsent(str(authority), 'owner', str(profile), lambda serial: lease)
    token = store.issue('owner', lease, 60).value
    ctx = mp.get_context('spawn')
    barrier, output = ctx.Barrier(2), ctx.Queue()
    processes = [ctx.Process(target=_consume, args=(str(authority), lease, token, barrier, output)) for _ in range(2)]
    for process in processes:
        process.start()
    assert sorted(output.get(timeout=30) for _ in processes) == [False, True]
    for process in processes:
        process.join(20)
        assert process.exitcode == 0
    assert store.active('owner', lease, token)
