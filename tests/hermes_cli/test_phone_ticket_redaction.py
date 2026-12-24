import logging

import pytest

from agent.redact import redact_sensitive_text
from hermes_cli.debug_redaction import redact_debug_support_text
from hermes_cli.dashboard_auth import ws_tickets
from hermes_cli.web_server_lifecycle import _TicketLogFilter


def test_phone_ticket_url_redaction_in_logs_and_support():
    secret = 'sensitive-phone-ticket'
    target = '/api/phone/ws?phone_ticket=' + secret + '&ok=1'
    record = logging.LogRecord('uvicorn.error', logging.INFO, '', 1, '%s', (target,), None)
    assert _TicketLogFilter().filter(record)
    assert secret not in record.getMessage()
    assert secret not in redact_debug_support_text('GET ' + target)
    assert secret not in redact_sensitive_text('https://host' + target, force=True, redact_url_credentials=True)
    assert secret not in redact_debug_support_text('https://host/?r=x%2526phone_ticket%253D' + secret)


def test_phone_ticket_expiry_and_single_use(monkeypatch):
    now = [1000]
    monkeypatch.setattr(ws_tickets.time, 'time', lambda: now[0])
    ws_tickets._reset_for_tests()
    try:
        ticket = ws_tickets.mint_ticket(user_id='phone-viewer', provider='phone-stream')
        assert ws_tickets.consume_ticket(ticket)['provider'] == 'phone-stream'
        with pytest.raises(ws_tickets.TicketInvalid):
            ws_tickets.consume_ticket(ticket)
        ticket = ws_tickets.mint_ticket(user_id='phone-viewer', provider='phone-stream')
        now[0] += ws_tickets.TTL_SECONDS + 1
        with pytest.raises(ws_tickets.TicketInvalid):
            ws_tickets.consume_ticket(ticket)
    finally:
        ws_tickets._reset_for_tests()
