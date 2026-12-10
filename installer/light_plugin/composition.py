"""Bind the serving exports to authenticated socket clients; never construct a local desk."""

import hashlib
import os
from pathlib import Path

SURFACES = ("telegram-perp", "telegram-spot")


def compose(cfg):
    from plugins.trade import wizard, tradespot_wizard, trade_runtime_identity as identity
    from plugins.trade.trade_client import SocketTradeClient
    from tradecore.telegram.receiver import publish
    from tradecore.telegram.receipt_keyboard import telegram_actor_key

    source = Path(cfg["source"])
    site = Path(cfg["venv"]) / "lib/python3.11/site-packages"
    manifest = identity.origin_json(identity.MANIFEST.read_bytes())
    if manifest["root"] != str(source) or manifest["revision"] != cfg["revision"]:
        raise RuntimeError("backend bound to another product release")
    for module, cls, desk in (
        (wizard, wizard.TradeWizard, "perp"),
        (tradespot_wizard, tradespot_wizard.TradeSpotWizard, "spot"),
    ):
        client = SocketTradeClient(
            identity.RUNTIME / "trade.sock", identity.RUNTIME / "token", desk=desk, require_ready=True
        )
        identity.attest_frontend("telegram", client)
        receiver = cls(client)
        publish(module, cls, lambda: receiver)
    modules = {"trade": wizard, "tradespot": tradespot_wizard}

    def active(d, msg):
        m = modules[d]
        receiver = getattr(m, f"handle_{d}_text").__self__
        return (
            telegram_actor_key(receiver, m._workflow._chat_key_from_message(msg), msg.from_user)
            in receiver._states
        )

    return modules, lambda: observe(identity, manifest, site), active


def observe(identity, manifest, site):
    runtime = identity.RUNTIME
    outputs = [runtime / f"{s}.{os.getpid()}.origins.json" for s in SURFACES]
    try:
        for p in outputs:
            p.unlink(missing_ok=True)
        epoch = (runtime / "epoch").read_text()
        if (
            manifest != identity.origin_json(identity.MANIFEST.read_bytes())
            or hashlib.sha256(Path("/proc/self/exe").read_bytes()).hexdigest()
            != manifest["light_runtime"]["gateway_executable_sha256"]
            or not set(SURFACES)
            <= identity.required_surfaces(identity.MANIFEST.with_name("frontends.json"))
        ):
            raise RuntimeError("gateway identity/selected role changed")
        core = identity.measure_core(manifest["tradecore"], site=site)
        for surface, path in zip(SURFACES, outputs):
            report = identity.measure(manifest, identity.SURFACES[surface])
            binding, client = identity._registered_binding(manifest, surface, core)
            identity.private_json(
                path,
                dict(report, schema=2, surface=surface, epoch=epoch, tradecore=core, binding=binding),
            )
        if (runtime / "epoch").read_text() != epoch:
            raise RuntimeError("backend epoch changed")
        client.check_frontend_origin()
        if (runtime / "epoch").read_text() != epoch:
            raise RuntimeError("backend epoch changed during admission")
    except BaseException:
        for p in outputs:
            p.unlink(missing_ok=True)
        raise
