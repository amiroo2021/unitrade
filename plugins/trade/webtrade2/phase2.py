"""WebTrade2 Phase 2 service: write-side surface over TradeDesk.

Application-level independent from WebTrade (:9001): does NOT share an
in-memory WebTradeService instance, does NOT call WebTrade over HTTP,
does NOT duplicate exchange-specific trading logic. Reuses shared
primitives (TradeDesk, canonical types, ladder_math, PreviewPlanStore)
where safe.

Hard server-side gates:
  - WEBTRADE2_WRITE_ENABLED: when 0, every write endpoint returns 423
    PHASE2_DISABLED. The frontend must also disable write controls, but
    the server gate is authoritative.
  - WEBTRADE2_DRY_RUN: when 1, the execute path returns DRY_RUN status
    WITHOUT calling desk.execute on a write op. Never fabricates
    VERIFIED/SUBMITTED status; never fabricates exchange_order_ids.

Preview plan is bound to:
  - exchange, account, market_type, instrument (symbol), side, operation,
    final normalized price/size, reduce_only where relevant.
HMAC integrity, short TTL, one-shot consume, replay protection are
inherited from PreviewPlanStore.

Status normalization:
  - DRY_RUN             (dry-run path; never reached exchange)
  - VERIFIED            (post-submit evidence verifies exchange state)
  - SUBMITTED           (accepted, but verification not established)
  - PARTIALLY_SUBMITTED (some children accepted, some not)
  - REJECTED            (exchange refused)
  - FAILED              (transport / non-exchange error)
  - UNKNOWN             (we don't know)
"""

from __future__ import annotations

import logging
import time
from dataclasses import asdict, is_dataclass
from decimal import Decimal, InvalidOperation
from typing import Any, Dict, List, Optional, Tuple

from ..tradedesk import TradeDesk  # type and measured origin; never construct here
from ..trade_client import frontend_client
from ..ladder_math import build_ladder_children, quantize_to_increment
from ..webtrade.preview_plans import PreviewPlanStore

from tradecore.webtrade2_phase2 import (
    WebTrade2Phase2ServiceBase,
    _LIVE_ACCOUNTS_WILDCARD,
    _WRITE_OPS,
    _dec,
    _fmt_dec,
    _normalize_live_accounts,
    _normalize_live_operations,
    _normalized_optional_side,
    _safe_error,
    _to_plain,
    logger,
)


class WebTrade2Phase2Service(WebTrade2Phase2ServiceBase):
    """Phase 2 write surface for WebTrade2.

    Stateless wrapper around TradeDesk + PreviewPlanStore. Holds the
    configuration so endpoints can read the kill-switch / dry-run
    flags without re-importing globals.
    """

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
        session_secret: str = "webtrade2-dev-secret",
        write_enabled: bool = False,
        dry_run: bool = True,
        preview_ttl_seconds: int = 300,
        ladder_enabled: bool = False,
        live_accounts: Any = None,
        live_operations: Any = None,
    ) -> None:
        self.desk = desk if desk is not None else frontend_client("webtrade2", desk="perp")
        self.write_enabled = bool(write_enabled)
        self.dry_run = bool(dry_run)
        # Step 7: ladder opt-in. Defaults to False; in LIVE mode the
        # server refuses LIVE ladder dispatches unless explicitly opted
        # in via env (WEBTRADE2_LADDER_ENABLED=1).
        self.ladder_enabled = bool(ladder_enabled)
        # Step 8 (Pre-LIVE hardening): account-level LIVE allowlist.
        # Empty set means NO account is eligible for LIVE mutations; LIVE
        # is gated exclusively through this frozenset. The allowlist is
        # NOT a preview blocker — previews still run regardless of LIVE
        # eligibility so DRY_RUN tests can validate behavior.
        #
        # When ``live_accounts_wildcard`` is True, the empty frozenset is
        # the intentional wildcard state — every (exchange, account)
        # that resolves through TradeDesk/agent discovery becomes
        # eligible. Wildcard mode does NOT bypass exchange/account
        # resolution; the trade still has to be supported by the agent.
        self.live_accounts: "frozenset[tuple[str, str]]"
        self.live_accounts_wildcard: bool
        (
            self.live_accounts,
            self.live_accounts_wildcard,
        ) = _normalize_live_accounts(live_accounts)
        # Step 9 (Pre-LIVE hardening): operation-level LIVE allowlist.
        # Empty set means NO mutation operation may dispatch in LIVE mode
        # regardless of the account allowlist. Ladders remain governed
        # by ladder_enabled + the "ladder in live_operations" rule, which
        # is implemented inside the ladder execute path.
        self.live_operations: "frozenset[str]" = _normalize_live_operations(live_operations)
        self.previews = PreviewPlanStore(session_secret, ttl_seconds=int(preview_ttl_seconds))

    # ---- preview_order --------------------------------------------------

    # ---- preview_ladder -------------------------------------------------

    # ---- execute_preview ------------------------------------------------

    # ---- one-shot write operations (TP / SL / Close / Cancel group) ----

    # public wrappers -----------------------------------------------------

    def set_tp(self, exchange: str, account: str, symbol: str, price: str, side: str = "", *, target=None) -> Dict[str, Any]:
        verr = self._validate_inputs(exchange=exchange, account=account, symbol=symbol, side="buy",
                                     extra_required=(("price", price),))
        if verr:
            return verr
        return self._one_shot(operation="set_tp", exchange=exchange, account=account,
                              symbol=symbol, side=side, extra={**(target or {}), "price": str(price).strip()},
                              preview_kind="set_tp")

    def set_sl(self, exchange: str, account: str, symbol: str, price: str, side: str = "", *, target=None) -> Dict[str, Any]:
        verr = self._validate_inputs(exchange=exchange, account=account, symbol=symbol, side="buy",
                                     extra_required=(("price", price),))
        if verr:
            return verr
        return self._one_shot(operation="set_sl", exchange=exchange, account=account,
                              symbol=symbol, side=side, extra={**(target or {}), "price": str(price).strip()},
                              preview_kind="set_sl")

    def close_position(self, exchange: str, account: str, symbol: str, side: str = "", *, target=None) -> Dict[str, Any]:
        return self._one_shot(operation="close_position", exchange=exchange, account=account,
                              symbol=symbol, side=side, extra=(target or {}), preview_kind="close_position")

    @staticmethod
    def _ladder_scope_error(exchange):
        from ..venue_scope import scope_error
        return scope_error(dict(operation="ladder", exchange=exchange, preview_children=[]), "perp")


__all__ = ["WebTrade2Phase2Service"]
