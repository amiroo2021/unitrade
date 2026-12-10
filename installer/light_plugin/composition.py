"""Bind both Telegram desks to the single backend; never construct a local desk."""


def compose(cfg):
    from plugins.trade import wizard, tradespot_wizard
    from plugins.trade.trade_runtime_identity import RUNTIME
    from plugins.trade.trade_client import SocketTradeClient
    from tradecore.telegram.receiver import publish
    from tradecore.telegram.receipt_keyboard import telegram_actor_key

    clients = []
    for module, cls, desk in (
        (wizard, wizard.TradeWizard, "perp"),
        (tradespot_wizard, tradespot_wizard.TradeSpotWizard, "spot"),
    ):
        client = SocketTradeClient(RUNTIME / "trade.sock", RUNTIME / "token", desk=desk, require_ready=True)
        receiver = cls(client)
        publish(module, cls, lambda: receiver)
        clients.append(client)
    modules = {"trade": wizard, "tradespot": tradespot_wizard}

    def attach():
        # Called from the host's PTB mount only after both handlers are wired.
        for client in clients:
            client.health()
            client.check_frontend_origin()

    def active(d, msg):
        m = modules[d]
        receiver = getattr(m, f"handle_{d}_text").__self__
        return (
            telegram_actor_key(receiver, m._workflow._chat_key_from_message(msg), msg.from_user)
            in receiver._states
        )

    return modules, attach, active
