"""Read-only WebTrade2 service layer backed by TradeDesk.

This module deliberately routes only read operations through TradeDesk. Phase 1
has no execution/cancel/position-modification methods.
"""

from __future__ import annotations

import logging
from decimal import Decimal, InvalidOperation
from typing import Any, Dict, Iterable, List, Mapping, Optional

from ..ladder_math import build_ladder_children, ladder_vwap
from ..tradedesk import TradeDesk  # type and measured origin; never construct here
from ..trade_client import frontend_client
from ..webtrade.preview_plans import PreviewPlanStore

from tradecore.webtrade2_service import (
    WebTrade2ServiceBase,
    _WRITE_CAPS,
    _bool_feature,
    _decimal,
    _first_present,
    _plain,
    _sum_position_pnl,
    _volume_key,
    format_compact_volume,
    format_dynamic_price,
    format_pct_change,
    log,
)


class WebTrade2Service(WebTrade2ServiceBase):
    def __init__(self, desk: Optional[TradeDesk] = None, *, session_secret: str = "webtrade2-preview") -> None:
        self.desk = desk if desk is not None else frontend_client("webtrade2", desk="perp")
        self.preview_store = PreviewPlanStore(session_secret or "webtrade2-preview", ttl_seconds=300)

    def operation_progress(self, operation_id: str):
        status = getattr(self.desk, "status", None)
        if not callable(status):
            return {"available": False, "operation_id": operation_id}
        return status(operation_id)

    def _execute_read(self, request: Dict[str, Any]) -> Any:
        op = str(request.get("operation") or "")
        if op in _WRITE_CAPS:
            raise ValueError("WRITE_OPERATION_DISABLED")
        request = dict(request)
        request["confirmed"] = True
        return self.desk.execute(request)
