"""Phone streaming remains unavailable until trusted grant propagation exists."""
from unittest.mock import patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from hermes_cli import phone_stream
from hermes_cli.dashboard_auth import ws_tickets
from hermes_cli.web_routers import display


def test_phone_route_rejects_even_server_minted_ticket_without_trusted_admission():
    app = FastAPI()
    app.include_router(display.router)
    ticket = ws_tickets.mint_ticket(user_id="phone-viewer", provider="phone-stream", extra={
        "hermes_home": "/profile", "serial": "phone", "generation": 1,
    })
    with patch.object(phone_stream, "TRUSTED_PROFILE_ADMISSION", False), \
         patch.object(display, "_ws_request_is_allowed", return_value=True), \
         patch.object(phone_stream, "frame") as frame, TestClient(app) as client:
        with client.websocket_connect("/api/phone/ws?phone_ticket=" + ticket) as ws:
            with pytest.raises(WebSocketDisconnect) as exc:
                ws.receive_bytes()
        assert exc.value.code == 4401
        frame.assert_not_called()
    ws_tickets._reset_for_tests()


def test_existing_ledger_grant_cannot_enable_route_or_relay(tmp_path):
    from unittest.mock import AsyncMock
    from hermes_cli import web_server_display_relay
    from hermes_cli.phone_grants.sqlite_store import SQLitePhoneGrants

    ledger_dir = tmp_path / "ledger"
    ledger_dir.mkdir(mode=0o700)
    profile = tmp_path / "profile"
    profile.mkdir()
    ledger = SQLitePhoneGrants(str(ledger_dir), "owner")
    grant = ledger.grant("owner", str(profile), "phone", 60)
    assert ledger.allowed("owner", str(profile), "phone", grant.grant_id)
    assert phone_stream.TRUSTED_PROFILE_ADMISSION is False

    app = FastAPI()
    app.include_router(display.router)
    relay = AsyncMock()
    app.state.session_relay = relay
    ticket = ws_tickets.mint_ticket(user_id="phone-viewer", provider="phone-stream", extra={
        "hermes_home": str(profile), "serial": "phone", "generation": 1,
    })
    try:
        with patch.object(display, "_ws_request_is_allowed", return_value=True), \
             patch.object(web_server_display_relay, "relay_display", new_callable=AsyncMock) as relay_display, \
             patch.object(phone_stream, "packets") as packets, TestClient(app) as client:
            with client.websocket_connect("/api/phone/ws", params={"phone_ticket": ticket}) as ws:
                with pytest.raises(WebSocketDisconnect) as exc:
                    ws.receive_bytes()
            assert exc.value.code == 4401
            packets.assert_not_called()
            relay_display.assert_not_called()
    finally:
        ws_tickets._reset_for_tests()
