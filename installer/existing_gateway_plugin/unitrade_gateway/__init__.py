"""Native Hermes Telegram factory. Never build an application or start polling."""

def register(ctx):
    from pathlib import Path
    import json
    import os
    from .attach import mount
    from .contract import ADAPTER, RAW
    from .runtime import setup

    composition = owner = mounted = None

    def compose(adapter):
        nonlocal composition
        if composition is None:
            composition = setup(adapter)
        return composition

    def attach(app, adapter):
        nonlocal mounted
        # Invalidate the previous application's evidence BEFORE touching routes.
        # A failed retry must not look ready due to reports left by the first app.
        for surface in ('telegram-perp','telegram-spot'):
            (Path('/run/kam-trade-backend')/f'{surface}.{os.getpid()}.origins.json').unlink(missing_ok=True)
        mounted = None
        mount(app, adapter, lambda: compose(adapter))
        mounted = app

    def bind(app, adapter):
        nonlocal owner
        if getattr(adapter, '_owner_profile', None):
            return  # multiplexed secondary profiles are never attached
        if owner is not None and owner is not adapter:
            raise RuntimeError('second primary adapter requires fresh registration')
        if owner is None:
            owner = adapter
            pins = json.loads(Path(__file__).with_name('host-binding.json').read_bytes())['host_files']
            if pins[ADAPTER] == RAW:
                # This one stock revision invokes the native hook for the first
                # app, but calls only this instance's _register_handlers on retry.
                # Keep native first registration. Supplement ONLY our own factory
                # when this adapter builds a replacement, never patch host files
                # or replay other plugins' factories.
                core = adapter._register_handlers
                def register_on_rebuild(candidate):
                    if candidate is not mounted:
                        attach(candidate, adapter)
                    return core(candidate)
                adapter._register_handlers = register_on_rebuild
        attach(app, adapter)

    ctx.register_telegram_handler(bind)
