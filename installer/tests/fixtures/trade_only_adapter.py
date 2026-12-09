"""Synthetic trade-only adapter (test fixture only)."""
from __future__ import annotations

import logging
from typing import Any, Optional

logger = logging.getLogger(__name__)


class MessageType:
    TEXT = "text"
    COMMAND = "command"


class TelegramAdapter:
    """Minimal adapter body with the anchors KAM patches require."""

    name = "telegram"
    _bot = None
    _MODEL_PAGE_SIZE = 8

    async def _ensure_forum_commands(self, msg: Any) -> None:
        return None

    def _build_message_event(self, msg: Any, mtype: Any, update_id: Any = None) -> Any:
        return {"msg": msg, "type": mtype, "update_id": update_id}

    def _clean_bot_trigger_text(self, text: str) -> str:
        return text

    async def handle_message(self, event: Any) -> None:
        return None

    def _is_from_self(self, from_user: Any) -> bool:
        bot_id = getattr(self._bot, "id", None)
        user_id = getattr(from_user, "id", None)
        return bot_id is not None and user_id is not None and bot_id == user_id

    def _should_process_message(self, event: Any) -> bool:
        return True

    async def _handle_callback_query(self, update, context) -> None:
        query = update.callback_query
        data = getattr(query, "data", "") or ""
        if data.startswith("trade:"):
            from plugins.trade.wizard import handle_trade_callback
            return await handle_trade_callback(self, query, data)
        if data.startswith("backtest:"):
            from plugins.trade.backtest_wizard import handle_backtest_callback
            return await handle_backtest_callback(self, query, data)
        # --- Model picker callbacks ---
        return None

    async def _handle_text_message(self, update, context) -> None:
        msg = update.message
        await self._ensure_forum_commands(update.message)
        from plugins.trade.wizard import handle_trade_text
        from plugins.trade.backtest_wizard import handle_backtest_text
        if await handle_trade_text(self, msg) or await handle_backtest_text(self, msg):
            return
        event = self._build_message_event(msg, MessageType.TEXT, update_id=update.update_id)
        event.text = self._clean_bot_trigger_text(getattr(msg, "text", "") or "")
        await self.handle_message(event)
        return None

    async def _handle_command(self, update, context) -> None:
        msg = update.message
        await self._ensure_forum_commands(msg)
        first_token = (msg.text or "").split()[0] if msg.text else ""
        if first_token:
            cmd_body = first_token.lstrip("/").split("@", 1)[0].lower()
            if cmd_body == "trade":
                from plugins.trade.wizard import handle_trade_command
                return await handle_trade_command(self, msg)
            if cmd_body == "backtest":
                from plugins.trade.backtest_wizard import handle_backtest_command
                return await handle_backtest_command(self, msg)
        event = self._build_message_event(msg, MessageType.COMMAND, update_id=update.update_id)
        await self.handle_message(event)
        return None
