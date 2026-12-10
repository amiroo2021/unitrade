"""TradeDesk-backed service layer for WebTrade (read + write via TradeDesk)."""

from __future__ import annotations

import logging
import time
from dataclasses import asdict, is_dataclass
from decimal import Decimal, InvalidOperation
from threading import Lock
from typing import Any, Dict, List, Optional, Tuple

from ..tradedesk import TradeDesk  # type and measured origin; never construct here
from ..trade_client import frontend_client
from ..ladder_math import build_ladder_children, ladder_vwap, quantize_to_increment
from .formatting import format_money, format_pnl, format_price, format_size
from .preview_plans import PreviewPlanStore

from tradecore.webtrade_service import (
    WebTradeServiceBase,
    _BALANCE_CACHE_TTL_SECONDS,
    _POSITIONS_CACHE_TTL_SECONDS,
    _RESOLVE_CACHE_TTL_SECONDS,
    _account_alias,
    _account_label,
    _dec,
    _derive_mark,
    _fmt_dec,
    _to_plain,
    logger,
)


class WebTradeService(WebTradeServiceBase):
    """Thin facade over TradeDesk — no exchange-native secrets escape."""

    registered_previews = True

    @staticmethod
    def _request_from_preview(plan, exchange, account):
        from ..confirmation import apply_confirmation
        return apply_confirmation(plan["request"])

    @staticmethod
    def _pending_receipt(response, operation_id):
        from ..confirmation import pending_receipt
        return pending_receipt(response, operation_id)

    def __init__(
        self,
        desk: Optional[TradeDesk] = None,
        cache_ttl: float = _POSITIONS_CACHE_TTL_SECONDS,
        preview_store: Optional[PreviewPlanStore] = None,
        session_secret: str = "webtrade-dev-secret",
    ) -> None:
        self.desk = desk if desk is not None else frontend_client("webtrade", desk="perp")
        self.cache_ttl = float(cache_ttl)
        self.resolve_cache_ttl = _RESOLVE_CACHE_TTL_SECONDS
        self.balance_cache_ttl = _BALANCE_CACHE_TTL_SECONDS
        self._lock = Lock()
        # key -> (expires_at, timing_ms, CanonicalResponse-like dict payload)
        self._po_cache: Dict[Tuple[str, str], Tuple[float, float, Dict[str, Any]]] = {}
        # (exchange, account) -> (expires_at, timing_ms, normalized financials)
        self._bal_cache: Dict[Tuple[str, str], Tuple[float, float, Dict[str, Any]]] = {}
        # (exchange, account, symbol_key) -> (expires_at, payload)
        self._resolve_cache: Dict[Tuple[str, str, str], Tuple[float, Dict[str, Any]]] = {}
        self.previews = preview_store or PreviewPlanStore(session_secret, ttl_seconds=300)

    def operation_progress(self, operation_id: str):
        status = getattr(self.desk, "status", None)
        if not callable(status):
            return {"available": False, "operation_id": operation_id}
        return status(operation_id)

    def set_tp(self, exchange: str, account: str, symbol: str, price: str, side: str = "", *, target=None) -> Dict[str, Any]:
        return self._execute_write(
            "set_tp",
            exchange,
            account,
            {**(target or {}), **({"side": side} if side else {}), "symbol": str(symbol or "").strip(), "price": str(price or "").strip()},
        )

    def set_sl(self, exchange: str, account: str, symbol: str, price: str, side: str = "", *, target=None) -> Dict[str, Any]:
        return self._execute_write(
            "set_sl",
            exchange,
            account,
            {**(target or {}), **({"side": side} if side else {}), "symbol": str(symbol or "").strip(), "price": str(price or "").strip()},
        )

    def close_position(self, exchange: str, account: str, symbol: str, side: str = "", *, target=None) -> Dict[str, Any]:
        return self._execute_write(
            "close_position",
            exchange,
            account,
            {**(target or {}), **({"side": side} if side else {}), "symbol": str(symbol or "").strip()},
        )

    # --- New order / ladder preview + execute ---------------------------------

    def _round_order_price(self, exchange: str, price: Decimal, resolved: Dict[str, Any]) -> Decimal:
        px_inc, _ = self._meta_increments(resolved)
        if str(exchange).lower() == "hyperliquid":
            try:
                inst = resolved.get("instrument") or {}
                sz_decimals = inst.get("size_decimals") or inst.get("sz_decimals")
                return self.desk.preview_price(exchange, price, sz_decimals)
            except Exception:
                pass
        return quantize_to_increment(price, px_inc)

    def _venue_children(self, exchange, params):
        return self.desk.preview_ladder_children(exchange, params)

    def _pick(self, exchange, account, requested):
        from plugins.trade.instrument_picker import (
            INSTRUMENT_PICK_MAX,
            resolve_with_candidates,
        )

        return resolve_with_candidates(
            self.desk,
            exchange,
            account,
            requested,
            limit=INSTRUMENT_PICK_MAX,
        )

    @staticmethod
    def _ladder_scope_error(exchange):
        from ..venue_scope import scope_error
        return scope_error(dict(operation="ladder", exchange=exchange, preview_children=[]), "perp")
