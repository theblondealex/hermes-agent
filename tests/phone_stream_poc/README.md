# Phone stream transport slice — isolated test harness only

This branch is an isolated worktree, NOT a production patch or an installed plugin. Nothing is registered with the running Hermes gateway. The opt-in USB test accesses an authorized device via ADB and captures video in memory; other tests use synthetic data. There is no desktop UI, input dispatch, service deployment, or live configuration change.

## Real source local test

`test_real_scrcpy.py` exercises the actual Hermes RPC and phone WebSocket via in-process ASGI TestClient, with a test-only login ticket and patched fake profile/lease grant. It opens the real capture adapter and feeds received H.264 to ffmpeg, checking at least one decoded frame. It is not real OAuth, a real Mac, a network relay, or proof of production authorization. No public listener is opened. Admission stays disabled by default; patches exist only inside the test. Run only with explicit permission and an already authorized USB device:

```
PHONE_STREAM_TEST_SERIAL=YOUR_SERIAL PHONE_STREAM_TEST_ENCODER=c2.android.avc.encoder \
PYTHONPATH=tests/phone_stream_poc:. PYTHONDONTWRITEBYTECODE=1 \
python -m unittest tests.phone_stream_poc.test_real_scrcpy -v
```

The optional encoder is device dependent; omit the variable to try the default. Capture uses no input, unlock, audio or clipboard. Streaming has no fixed viewing duration: startup and partial packet reads have 15-second limits, while an idle socket reports a one-second heartbeat and checks the local child. The one-record queue applies backpressure. A single exclusive marker in the current OS user's shared phone state directory limits cooperating processes to one capture total, including different serials. A crash, source error, or uncertain cleanup can leave the marker permanently in place and block future captures. It does not coordinate other OS users, different state directories, or unrelated ADB clients. Cancellation cannot forcibly stop a blocked worker thread; if the join times out the marker remains held. Revocation is checked per record and immediately before send but can race a send. No device-side lifetime limit applies to streaming, so a host failure could leave a remote process alive. Production admission remains disabled; do not deploy.

### Manual marker recovery (only when capture is blocked)

Do not remove the marker merely because the viewer disconnected or an adb client exited. Stop all cooperating test processes and ensure no capture worker is still starting or cleaning up; coordinate with other users of the host and device. Independently inspect the authorized device's process list and confirm **every** `com.genymobile.scrcpy.Server` used by these tests has exited, and that no ambiguous/offline device or other OS user may be capturing it. A device reboot followed by confirmation that all host test processes are stopped is a conservative recovery if process identity cannot be established. If any of this is uncertain, leave the marker in place. Only after verification, remove the exact `capture-active` file in the test's explicitly selected coordinator state directory; do not remove the directory, lease database, quarantine, or any unrelated process/file. Never perform recovery against the live service as part of a test.

Each WebSocket binary message is one `>4sB3xQIII` header (28 bytes) followed by exactly the announced payload: magic `HPS1`, kind 1=session/2=config/3=key/4=delta, PTS in microseconds, width, height, payload length. Session resets width/height and decoder state; config is Annex B H.264 parameter data, to prepend to the following keyframe. Media width/height are zero. Reconfigure at session changes and retain matching config; delta loss requires keyframe recovery. No browser decoder or actual Mac transport has been tested.

## Actual Hermes core slice (worktree only)

Owner admission now checks the server-stamped transport identity against the host owner. Its host-root
`config.yaml` policy is `phone_stream: {enabled: true, serial: USB_SERIAL}`; missing, invalid, or
non-boolean opt-in fails closed, and the coordinator checks the selected device and active human or
matching agent lease generation. The flag remains hard-disabled regardless of configuration: the
capture integration is experimental and not ready to enable. The test-only override does not make
this deployable. The old separate grants database below is an unwired prior experiment and is not
used by this admission path.

The worktree declares `phone.observe` and `/api/phone/ws`, but **admission is disabled** by the hard gate. Profiles are execution contexts, not separate security principals; the single authenticated host owner may view a human lease or the selected profile's agent lease. The packaged coordinator is a snapshot of the local plugin coordinator and uses the same SQLite state; changes to either implementation must preserve protocol compatibility. The packaged scrcpy 5.2 server requires `adb` on the host PATH and a running local adb server. Do not deploy. Tests explicitly override the admission guard and use synthetic frames; this is not production authorization proof.

The adapter checks full authority and USB inventory before capture and approximately every two seconds thereafter; a read-only SQLite generation, expiry, boot and quarantine check fences each record and again immediately before send. USB/config changes may therefore take longer than two seconds to detect when ADB or scheduling is delayed. Capture runs outside the global writer lock so takeover can complete while capture blocks. A takeover can still occur after the final check but before or during send, and bytes already sent cannot be recalled. A stronger delivery guarantee needs a coordinated, bounded revocation/send protocol. This is not a production implementation.

`PYTHONPATH=. python tests/phone_stream_poc/benchmark_fencing.py` benchmarks the async per-check path with a temporary database and fake inventory, without ADB or phone access. One local run measured 1,000 checks in 0.484 seconds (0.484 ms/check, 2,064 checks/s). This is a SQLite microbenchmark, not end-to-end frame rate or USB integrity-check latency; a record normally incurs two checks.

Uvicorn request logging and Hermes support redaction scrub `phone_ticket`, but this is not a guarantee for reverse proxies, third-party WebSocket debug logs, exception telemetry, or other clients. These must be audited before enabling admission. Query tickets remain bearer credentials until consumed or expired. The vendored coordinator snapshot and scrcpy server provenance and future compatibility require review before deployment.

`sqlite_store.SQLitePhoneGrants` is an unwired cross-process ledger: an already-existing canonical POSIX directory owned by the effective UID must have mode 0700, and its database must be a regular owner-owned 0600 file with one link. Use a local filesystem, protect all ancestor directories, and treat every process running as that OS user as trusted. The configured owner and subject are trusted server-side inputs, not authentication: supplying client-selected strings defeats the check. The database binds its first configured owner, bounds grants and TTL, and serializes writes across processes; grants survive process restarts within the same boot. Expiry uses Linux CLOCK_BOOTTIME (including suspend), not wall time; missing boot identity or clock fails closed. Prior wall-clock grants and grants from another boot are discarded transactionally. All cooperating processes must use this version; old wall-clock implementations must not access the database. Authorization queries have snapshot semantics: revocation cannot retract a frame already in flight. This ledger is not wired to RPC, tickets, or stream revalidation, and does not enable admission. Before integration, establish a verified principal and profile binding across both processes and define/enforce revalidation and in-flight revocation semantics.

The dashboard socket gate stamps verified identity on `ws._hermes_auth_identity`; `gateway.owner_identity.principal_subject` maps recognized authenticated sign-ins to the host owner, and `SessionRelay` mints a gateway ticket for the socket. The handler now checks the transport identity, host opt-in and coordinator generation. No ledger is used. Independent-process owner, sign-out and relay behavior still needs end-to-end verification before the hard gate can be removed.

`test_core.py` tests the actual dispatcher and router with the real gateway authentication gate and a server-minted test login ticket (not OAuth), and drives the actual SessionRelay/admission/display-relay over a TCP connection to a fake gateway. The fake gateway simulates phone ticket issuance and consumes it once; its discovery dial is patched to a fixed loopback socket. The other end uses ASGI TestClient, not TCP. The source is synthetic and not the phone lease. In particular this is **not** an OAuth flow, independent-process end-to-end test, or evidence of remote profile/sign-out correctness. Test-only authentication and routing do not establish production authorization.

## Packaged capture compatibility checks

`test_scrcpy_protocol.py` imports the worktree's packaged adapter, not the older capture prototype. `test_package_compat.py` checks wheel archive asset SHA-256 values and coordinator bytes, checks the snapshot against an explicitly selected installed plugin core, and spawns separate processes using that plugin copy and the packaged coordinator against temporary SQLite state and fake ADB inventory. It covers takeover, transport change and quarantine; it does not exercise a real device or deployed gateway. The digests pin these particular vendored bytes, not their independent provenance.

Set `PHONE_CAPTURE_TEST_WHEEL` to a freshly built wheel and `PHONE_CAPTURE_PLUGIN_CORE` to the installed plugin's `core.py`. Tests needing an unset input are explicitly skipped; an invalid supplied path fails. Build from an isolated copy, not the live worktree: Hermes normally prohibits wheel builds and `HERMES_NIX_BUILD=1` is required for this packaging check. For example, copy the worktree to a scratch directory excluding `.git`, `build`, `*.egg-info`, caches and `node_modules`, then run `HERMES_NIX_BUILD=1 uv build --wheel COPY --out-dir DIST`. Run:

```
PHONE_CAPTURE_TEST_WHEEL=/path/to/fresh.whl PHONE_CAPTURE_PLUGIN_CORE=/path/to/installed/core.py \
PYTHONDONTWRITEBYTECODE=1 python -m unittest tests.phone_stream_poc.test_package_compat tests.phone_stream_poc.test_scrcpy_protocol -v
```

## Earlier standalone harness

`phone_poc.py` uses Hermes' actual in-memory, one-use, expiring `ws_tickets` store for a distinct `phone-poc` provider and a server-selected profile/serial/generation. A test-only bearer credential map authenticates the HTTP observe request. Its source is exclusively an in-memory synthetic phone; it cannot choose, dial or read any socket. The stream is binary, read-only, has a 4 KiB frame cap, no application frame queue, and checks the synthetic lease generation on every frame. This demonstrates a transport contract, not an actual phone capture or the production coordinator.

`relay_poc.py` is a separate temporary server that forwards observe to one configured loopback gateway, records only successful gateway-issued tickets, and relays binary frames only for recorded, unexpired, one-use admissions. The client cannot select the upstream. Both the relay and gateway close on client input. The fixed credential map, shared process ticket store and HTTP observe request are test stand-ins, **not** Hermes OAuth, `display.observe` JSON-RPC, standalone `SessionRelay`, Host/Origin enforcement, browser sign-out, TLS or production authorization. A stolen unspent ticket is a bearer capability; it is not independently tied to the viewer's profile at redemption. The test's synthetic permission/generation is not the real cross-process SQLite lease, so it proves no lease security. Revocation may race a frame already being sent, even in the prototype.

Run from this worktree (requires FastAPI, httpx, uvicorn, websockets):

```
PYTHONPATH=tests/phone_stream_poc:. PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests/phone_stream_poc -v
```

The tests exercise direct and relay TCP HTTP/WebSocket paths with synthetic binary frames: unauthenticated rejection, cross-profile serial rejection, forbidden source/socket fields, expired/one-use/wrong-provider tickets, generation change, input denial, size bounds and a gateway ticket not observed by the relay. Expiry is simulated by setting the ticket store's deadline to the past, not by waiting 30 seconds. The two servers are threads in the same process. These tests do not prove production security or OAuth compatibility.

## Before any deployment

Validate and complete the authenticated per-profile RPC and gateway/standalone relay integration against the actual deployed Hermes revision; independently verify Host/Origin, sign-out, profile routing and separate gateway processes. Adapt the phone plugin's real shared coordinator and input quarantine, model takeover/expiry/disconnect and bound source shutdown without holding its global SQLite lock forever. Select and implement an approved, bounded phone capture source and a dedicated Phone pane; do not bypass guarded input or reuse a video frame as the current exact-PNG tap token. Add real transport limits, resource and concurrency limits, clock and lifecycle tests, credential secrecy, sign-out tests, and actual remote OAuth/Mac/phone end-to-end performance tests. Have the design and patch reviewed before deployment. This test harness must never be deployed as-is.
