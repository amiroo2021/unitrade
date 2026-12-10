"""Opt-in UniTrade composition root. No local desk is constructed or injected."""
from collections.abc import Callable
from functools import partial

from tradecore.contracts import BoundLimitReader, LadderLimitPort, ReadUnavailable, Scope, ScopeDenied, TradingScope
from tradecore.trading_port import Grant, Receipt, SessionPort, TradingPort, check_binding, scoped_receipt

from .confirmation import ReadOnlyRefusal, apply_confirmation, confirmation_fingerprint
from .trade_client import SocketTradeClient, frontend_client


def bind_ladder_limits(scope: Scope, authorized: Callable[[Scope], bool], *, frontend: str) -> LadderLimitPort:
    """Use product transport configuration and its normal frontend attestation.

    The product supplies the trusted session ACL. Only public venue metadata
    crosses the existing token-authenticated RPC, never account/private reads.
    """
    if type(scope) is not Scope or (scope.desk, scope.venue) != ('perp', 'ondoperps') or authorized(scope) is not True:
        raise ScopeDenied('not authorized for this pilot')
    if frontend not in ('telegram', 'webtrade', 'webtrade2'):
        raise ValueError('unknown frontend')
    client = frontend_client(frontend, desk=scope.desk)
    if type(client) is not SocketTradeClient or client.desk != scope.desk:
        raise RuntimeError('pilot requires configured UniTrade socket transport')
    return BoundLimitReader(scope, authorized, partial(client.ladder_max_orders_per_instrument, scope.venue))



def bind_trading(scope: TradingScope, authorized: Grant, *, frontend: str) -> TradingPort:
    """Authenticated product composition only. Never construct a local desk."""
    check_binding(scope, authorized)
    if frontend not in ('telegram', 'webtrade', 'webtrade2'):
        raise ValueError('unknown frontend')
    client = frontend_client(frontend, desk=scope.desk)
    if type(client) is not SocketTradeClient or client.desk != scope.desk:
        raise RuntimeError('configured UniTrade socket required')
    return _BackendSession(scope, authorized, client)


class _BackendSession(SessionPort):
    _remote = True

    def _preview_price(self, scope, price, size_decimals):
        try:
            return self._authority.preview_price(scope.venue, price, size_decimals)
        except Exception:
            raise ReadUnavailable('backend price normalization unavailable') from None

    def _register(self, preview):
        self._authority.register_preview(preview.request())
        if self._row(preview)['state'] != 'preview':
            raise ValueError('registration did not yield a fresh preview')

    def _row(self, p):
        try:
            row = self._authority.status(p.operation_id)
            result = row.get('result')
            request = p.request()
            if result is not None and (type(result) is not dict or any(
                    result.get(k) != request[k] for k in ('operation','exchange','account'))):
                raise ValueError
            if (row.get('ok') is not True or row.get('write') is not True or row.get('desk') != self._scope.desk
                    or row.get('operation_id') != p.operation_id
                    or row.get('fingerprint') != confirmation_fingerprint(p.request())
                    or row.get('state') not in {'preview','running','pending','ambiguous','partial','complete',
                                                'rejected','reconciled_accepted','reconciled_rejected'}):
                raise ValueError
        except Exception:
            raise ReadUnavailable('no matching backend operation receipt') from None
        return row

    def _submit(self, preview):
        # Client already handles a lost reply by reading status, never re-executing.
        # Only a matching authoritative journal row may report a terminal result.
        try:
            response = self._authority.execute(apply_confirmation(preview.request()))
            not_admitted = isinstance(response, ReadOnlyRefusal) and response.data['operation_id'] == preview.operation_id
        except Exception as exc:
            not_admitted = isinstance(exc, RuntimeError) and str(exc) in ('draining', 'invalid execution owner')
        try:
            row = self._row(preview)
            state = row['state']
        except ReadUnavailable:
            return Receipt(preview.operation_id, 'unknown')
        if state == 'preview':
            state = 'not_admitted' if not_admitted else 'unknown'
        return scoped_receipt(preview, state, row.get('result'))

    def status(self, scope, preview):
        self._check_preview(scope, preview, 'status')
        row = self._row(preview)
        self._check_preview(scope, preview, 'status')
        return scoped_receipt(preview, row['state'], row.get('result'))

    def progress(self, scope, preview):
        self._check_preview(scope, preview, 'progress')
        events = self._row(preview).get('events')
        if type(events) is not list or any(type(ev) is not dict for ev in events):
            raise ReadUnavailable('invalid progress stream')
        self._check_preview(scope, preview, 'progress')
        return tuple({k:ev[k] for k in ('kind','phase','status','placed','total')
                      if type(ev.get(k)) in (str,int)} for ev in events)
