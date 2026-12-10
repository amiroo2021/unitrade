"""Frontend-facing trade client.

Product frontend construction binds only an authenticated backend socket.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any


class InvalidBackendToken(RuntimeError):
    """A credential file is not a backend-issued token."""


class InProcessTradeClient:
    """Delegate to the existing desks. Does not add a second engine."""

    def __init__(self, perp: Any, spot: Any = None, *, desk="perp") -> None:
        if desk not in ("perp", "spot") or (desk == "spot" and spot is None):
            raise ValueError("unknown or unavailable desk")
        self.desk = desk
        self._bound = spot if desk == "spot" else perp

    def list_exchanges(self):
        return self._bound.list_exchanges()

    def list_accounts(self, exchange):
        return self._bound.list_accounts(exchange)

    def capabilities(self, exchange):
        return self._bound.capabilities(exchange)

    def ladder_max_orders_per_instrument(self, exchange):
        return self._bound.ladder_max_orders_per_instrument(exchange)

    def plan_ladder(self, request):
        return self._bound.plan_ladder(request)

    def execute(self, request):
        if request.get("desk", self.desk) != self.desk:
            raise RuntimeError("request desk does not match client")
        return self._bound.execute(request)


def _matching_correlation(correlation, request):
    """Independent check of the journal's public projection of a wire request."""
    import json

    keys = ('desk', 'exchange', 'account', 'operation', 'symbol', 'ticket', 'tickets', 'order_id',
            'order_ids', 'client_order_id', 'client_order_ids', 'execution_id', 'exchange_order_id',
            'exchange_instrument', 'side', 'price', 'quantity', 'volume', 'size', 'cloid', 'clOrdId',
            'clOrdID', 'clientOrderId', 'clientId', 'client_id', 'client_order_index', 'clientOrderIndex',
            'newClientOrderId')

    def project(fields):
        scalar = (str, int, float)
        return {k: v for k, v in fields.items() if k in keys and
                (isinstance(v, scalar) or isinstance(v, list) and all(isinstance(i, scalar) for i in v))}

    expected = project(request)
    if (request['desk'] == 'spot' and str(request.get('exchange')).strip().lower() == 'mexc'
            and request['operation'] == 'new_order'):
        # The journal records the venue-facing alias, not necessarily the original ID.
        alias = str(request.get('client_order_id') or request.get('newClientOrderId') or '').strip()
        expected.pop('newClientOrderId', None)
        if alias:
            expected['newClientOrderId'] = alias[:32]
    if isinstance(request.get('children'), list):
        expected['children'] = [project(child) for child in request['children'] if isinstance(child, dict)]
    # Python dict equality alone treats False as 0 and True as 1.
    return json.dumps(correlation, sort_keys=True) == json.dumps(expected, sort_keys=True)


class SocketTradeClient:
    """Talk to the one backend. A dropped call queries the operation id."""

    def __init__(self, socket_path, token_path, timeout_s: float = 2, *, desk="perp", require_ready=False) -> None:
        if desk not in ("perp", "spot"):
            raise ValueError("unknown desk")
        self.desk = desk
        self.socket_path = str(socket_path)
        self.token_path = Path(token_path)
        self.timeout_s = timeout_s
        self._require_ready = require_ready
        import threading
        self._subscription_lock = threading.Lock()
        self._subscriptions = {}

    @property
    def token(self) -> str:
        # The backend creates a private regular file containing token_hex(32).
        # Never send arbitrary file contents as an IPC credential, or wait on a FIFO.
        import os
        import re
        import stat
        fd = os.open(self.token_path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as stream:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise InvalidBackendToken('invalid backend token file')
            token = stream.read(66)
        if not re.fullmatch(rb'[0-9a-f]{64}\n?', token):
            raise InvalidBackendToken('invalid backend token')
        return token.rstrip(b'\n').decode('ascii')

    def register_preview(self, request: dict):
        operation_id = request.get("operation_id")
        if not operation_id or request.get("desk") != self.desk:
            raise RuntimeError("preview operation_id and matching desk required")
        reply = self._roundtrip({"token": self.token, "method": "register_preview", "desk": self.desk,
                                 "operation_id": operation_id, "request": request})
        if not reply.get("ok"):
            raise RuntimeError(reply.get("error") or "preview registration failed")
        return operation_id

    def check_frontend_origin(self):
        reply=self._roundtrip({'method':'frontend_origin','token':self.token,'desk':self.desk})
        if reply.get('ok') is not True or reply.get('frontend_origin') is not True:
            raise RuntimeError('current frontend socket origin refused')

    def execute(self, request: dict):
        import uuid
        import time
        from .execution_owner import READ_OPERATIONS
        from .canonical import CanonicalResponse

        write = request.get("operation") not in READ_OPERATIONS
        operation_id = request.get("operation_id")
        if write and not operation_id:
            raise RuntimeError("write requires a preexisting preview operation_id")
        if (write or "desk" in request) and request.get("desk") != self.desk:
            raise RuntimeError("request desk does not match client")
        operation_id = operation_id or uuid.uuid4().hex
        callback = request.get("on_progress")
        body = {"token": self.token, "method": "execute", "desk": self.desk,
                "operation_id": operation_id, "confirmed": request.get("confirmed", False),
                "request": {k: v for k, v in request.items() if k != "on_progress"}}
        import json
        from .confirmation import _json_value, confirmation_fingerprint
        # Snapshot exactly what the backend sees (not mutable input or Decimal objects).
        body['request'] = json.loads(json.dumps(body['request'], default=_json_value, allow_nan=False))
        identity = dict(body['request'], desk=self.desk, operation_id=operation_id)
        expected = confirmation_fingerprint(identity)
        poller = self._start_progress_poll(operation_id, callback, expected)
        reply = {}
        try:
            try:
                reply = self._roundtrip(body)
            except (OSError, ValueError):
                # The submit may have reached the backend. Only read its receipt.
                reply = self._recover_status(operation_id, expected)
            else:
                # Only the immediate, unambiguous refusal for THIS sealed write is definite.
                # A timeout followed by a preview-only status can never establish that.
                if (write and request.get('confirmed') is True and request.get('confirmation_fingerprint') == expected
                        and reply.get('error') == 'read-only: writes not enabled'):
                    if reply == {'ok': False, 'operation_id': operation_id, 'error': 'read-only: writes not enabled'}:
                        from .confirmation import ReadOnlyRefusal
                        return ReadOnlyRefusal.for_request(request)
                    reply = self._recover_status(operation_id, expected)
            while True:
                if reply.get('ok') is False:
                    raise RuntimeError(reply.get('error') or 'backend rejected request')
                receipt = self._execute_receipt(reply, identity, write, expected)
                if receipt is None:
                    # No evidence either of acceptance or rejection; discard foreign data.
                    reply = {}
                    return CanonicalResponse(False, identity['operation'], identity.get('exchange', ''),
                                             identity.get('account', ''),
                                             data={'state': 'unknown', 'operation_id': operation_id})
                if not callable(callback) or reply['state'] != 'running' or poller[0].is_set():
                    return receipt
                time.sleep(0.1)
                reply = self._recover_status(operation_id, expected)
        finally:
            if not reply.get("ok") or reply.get("state") not in {"running","pending","ambiguous","unknown"}:
                self._stop_progress_poll(poller, callback, operation_id, expected)

    @staticmethod
    def _execute_receipt(row, request, write, fingerprint):
        """Decode only journal rows bound to this submission, before canonical coercion."""
        from dataclasses import fields as dataclass_fields, replace
        from decimal import InvalidOperation
        from .canonical import CanonicalResponse
        from .trade_rpc import response_from_wire

        state = row.get('state')
        ident = request['operation_id']
        correlation = row.get('correlation')
        # Actor/session are sealed by the originating preview ID or fingerprint;
        # the backend does not send separate actor/market overrides in a receipt.
        fields = {'ok', 'state', 'operation_id', 'fingerprint', 'desk', 'write', 'correlation',
                  'events', 'event_offset', 'started_at', 'result', 'error'}
        reconciled = state in ('reconciled_accepted', 'reconciled_rejected')
        if reconciled:
            fields.update(('resubmitted', 'evidence'))
        if (row.get('ok') is not True or set(row) - fields or row.get('operation_id') != ident
                or row.get('fingerprint') != fingerprint or row.get('desk') != request['desk']
                or row.get('write') is not write or not isinstance(correlation, dict)
                or state not in ('complete', 'rejected', 'running', 'partial', 'pending', 'ambiguous',
                                 'reconciled_accepted', 'reconciled_rejected')
                or not write and state not in ('running', 'complete', 'rejected')):
            return None
        if (not _matching_correlation(correlation, request)
                or not isinstance(row.get('events'), list) or any(not isinstance(e, dict) for e in row['events'])
                or type(row.get('event_offset', 0)) is not int or row.get('event_offset', 0) < 0):
            return None
        result = row.get('result')
        if reconciled and (row.get('resubmitted') is not False or not isinstance(row.get('evidence'), str)
                           or not row['evidence'].strip() or not isinstance(result, dict)
                           or not isinstance(result.get('data'), dict) or result['data'].get('state') != state
                           or result['data'].get('operation_id') != ident or result['data'].get('resubmitted') is not False):
            return None
        accepted = state in ('complete', 'reconciled_accepted')
        terminal = accepted or state in ('rejected', 'reconciled_rejected')
        if result is None:
            if accepted or reconciled or state == 'partial' or (write and state == 'rejected'):
                return None
            response = CanonicalResponse(False, request['operation'], request.get('exchange', ''), request.get('account', ''))
        else:
            if (not isinstance(result, dict) or set(result) - {f.name for f in dataclass_fields(CanonicalResponse)}
                    or state == 'running' or type(result.get('success')) is not bool
                    or any(result.get(k) != request.get(k, '') for k in ('operation', 'exchange', 'account'))
                    or terminal and result['success'] is not accepted
                    or accepted and (result.get('error') is not None or not reconciled and 'error' in row)
                    or result.get('data') is not None and (not isinstance(result['data'], dict)
                        or result['data'].get('operation_id', ident) != ident)):
                return None
            try:
                response = response_from_wire(result)
            except (AttributeError, KeyError, TypeError, ValueError, InvalidOperation):
                return None
            if terminal:
                return response
        return replace(response, success=False, data=dict(response.data or {}, state=state, operation_id=ident))

    def _recover_status(self, operation_id, expected):
        try:
            row = self.status(operation_id)
            if row.get('ok') is True:
                if (row.get('operation_id') == operation_id and row.get('fingerprint') is not None
                        and row['fingerprint'] != expected):
                    raise RuntimeError('operation payload conflict')
                return row  # Apply the same receipt validation as a direct execute reply.
        except (OSError, ValueError, InvalidBackendToken):
            pass
        return {}

    def _detach(self, operation_id=None, callback=None):
        with self._subscription_lock:
            selected = []
            for ident, listeners in list(self._subscriptions.items()):
                if operation_id is not None and ident != operation_id: continue
                for stop, record in list(listeners.items()):
                    if callback is not None and record[0] is not callback: continue
                    selected.append((stop, *record[1:])); del listeners[stop]
                if not listeners: self._subscriptions.pop(ident, None)
        for stop, detached, gate in selected:
            with gate:
                detached.set(); stop.set()
        return len(selected)

    def detach_progress(self, operation_id):
        return self._detach(operation_id=operation_id)

    def detach_callback(self, callback):
        """Drop one display pump's listeners without detaching other subscribers."""
        return self._detach(callback=callback)

    def _start_progress_poll(self, operation_id: str, callback, expected):
        if not operation_id or not callable(callback): return None
        import threading
        stop = threading.Event(); detached=threading.Event(); gate=threading.RLock()
        seen={"n":0}
        def emit(row):
            with gate:
                if not detached.is_set() and row.get('fingerprint') == expected:
                    self._emit_new(callback,row.get('events') or [],seen,row.get('event_offset',0))
        with self._subscription_lock:
            self._subscriptions.setdefault(operation_id, {})[stop]=(callback,detached,gate)
        def poll():
            try:
                while not stop.is_set():
                    try: row=self.status(operation_id)
                    except Exception:
                        stop.wait(.25); continue
                    emit(row)
                    if row.get('state') not in {None,'preview','running','pending','ambiguous'}: return
                    stop.wait(.02 if row.get('state')=='running' else .25)
            finally:
                with self._subscription_lock:
                    listeners=self._subscriptions.get(operation_id)
                    if listeners is not None:
                        listeners.pop(stop,None)
                        if not listeners: self._subscriptions.pop(operation_id,None)
        thread=threading.Thread(target=poll,daemon=True); thread.start()
        return stop,thread,emit

    def _stop_progress_poll(self, poller, callback, operation_id, expected):
        if poller is None: return
        stop,thread,emit=poller
        stop.set();thread.join(timeout=.5)
        if thread.is_alive(): return
        try: row=self.status(operation_id)
        except Exception: return
        emit(row)  # the same guarded delivery path: explicit detach suppresses final flush

    @staticmethod
    def _emit_new(callback, events, seen, offset=0) -> None:
        for event in events[max(0, seen["n"]-offset):]:
            if event.get("kind") in {"progress", "milestone"} or event.get("milestone") or event.get("phase"):
                try:
                    callback(event)
                except Exception:
                    pass  # Presentation failures cannot change the committed result.
        seen["n"] = max(seen["n"], offset + len(events))

    def status(self, operation_id: str) -> dict:
        row = self._roundtrip({"token": self.token, "method": "status", "operation_id": operation_id, "desk": self.desk})
        if row.get("desk", self.desk) != self.desk:
            return {"ok": False, "error": "unknown operation", "operation_id": operation_id}
        return row

    def _read(self, name, *args):
        from .trade_rpc import encode_value, decode_result
        reply = self._roundtrip({"token": self.token, "method": "call", "desk": self.desk,
                                 "name": name, "args": encode_value(list(args))})
        if not reply.get("ok"):
            if reply.get("invalid_plan"):
                raise ValueError(reply["error"])
            raise RuntimeError(reply.get("error") or "read failed")
        return decode_result(name, reply["result"])

    def list_exchanges(self):
        return self._read("list_exchanges")

    def list_accounts(self, exchange):
        return self._read("list_accounts", exchange)

    def capabilities(self, exchange):
        return self._read("capabilities", exchange)

    def ladder_max_orders_per_instrument(self, exchange):
        return self._read("ladder_max_orders_per_instrument", exchange)

    def plan_ladder(self, request):
        return self._read("plan_ladder", request)

    def plan_protection(self, **kwargs):
        return self._read("plan_protection", kwargs)

    def progress_capability(self, exchange):
        return self._read("progress_capability", exchange)

    def reconcile_ladder(self, exchange, account, symbol, execution_id):
        return self._read("reconcile_ladder", exchange, account, symbol, execution_id)

    def reconcile_orders(self, exchange, account, symbol, scope):
        return self._read("reconcile_orders", exchange, account, symbol, scope)

    def preview_price(self, exchange, price, size_decimals):
        return self._read("preview_price", exchange, price, size_decimals)

    def preview_ladder_children(self, exchange, params):
        return self._read("preview_ladder_children", exchange, params)

    def health(self) -> dict:
        reply = self._roundtrip({"token": self.token, "method": "health"})
        if not isinstance(reply, dict) or reply.get('ok') is not True:
            raise RuntimeError('backend health authentication failed')
        if set(reply) != {'ok', 'ready', 'draining', 'mode'}:
            raise RuntimeError('invalid backend health envelope')
        mode = reply.get('mode')
        if (not isinstance(mode, str) or mode not in {'read-only', 'acquired', 'live', 'draining', 'stopped', 'transferred'}
                or reply.get('ready') is not (mode in {'read-only', 'acquired', 'live'})
                or reply.get('draining') is not (mode == 'draining')):
            raise RuntimeError('invalid backend health response')
        if self._require_ready and not reply['ready']:
            raise RuntimeError('backend not ready')
        return reply

    def _roundtrip(self, body: dict) -> dict:
        import json
        import socket
        from decimal import Decimal
        def decimal_string(value):
            if isinstance(value, Decimal):
                return str(value)
            raise TypeError("unsupported request value")
        wire = json.dumps(body, default=decimal_string, allow_nan=False).encode() + b"\n"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(20 if body.get('method')=='frontend_origin' else self.timeout_s)
            conn.connect(self.socket_path)
            conn.sendall(wire)
            with conn.makefile("rb") as stream:
                raw = stream.readline(4097) if body.get("method") in ("health", "frontend_origin") else stream.readline()
        if not raw.endswith(b"\n"):
            raise ConnectionError("incomplete backend reply")
        def unique_members(pairs):
            obj = dict(pairs)
            if len(obj) != len(pairs):
                raise ValueError("ambiguous backend reply")
            return obj
        if body.get('method') in ('health','frontend_origin') and len(raw) > 4096:
            raise ValueError("oversized backend health response")
        reply = json.loads(raw, object_pairs_hook=unique_members)
        if type(reply) is not dict or type(reply.get('ok')) is not bool:
            raise ValueError("invalid backend reply")
        return reply


def frontend_client(name: str, *, desk="perp") -> SocketTradeClient:
    """Bind the named UniTrade frontend, or fail before it can serve requests."""
    import os
    from .trade_runtime_identity import attest_frontend

    if name not in {"telegram", "webtrade", "webtrade2"}:
        raise ValueError("unknown frontend")
    socket_path = os.environ.get("TRADE_BACKEND_SOCKET", "")
    token_path = os.environ.get("TRADE_BACKEND_TOKEN", "")
    if not Path(socket_path).is_absolute():
        raise RuntimeError(f"{name} requires an absolute backend socket path")
    if not Path(token_path).is_absolute():
        raise RuntimeError(f"{name} has no token or invalid backend token path")
    client = SocketTradeClient(socket_path, token_path, desk=desk, require_ready=True)
    # Release policy must validate the endpoint before it sees any credential.
    # Without a manifest the attestation hook is inert; health is still required.
    attest_frontend(name, client)
    client.health()
    return client
