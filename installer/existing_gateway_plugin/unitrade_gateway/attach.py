"""PTB ingress. No desk constructor, exchange API, or secondary poller lives here."""
import logging
from types import MappingProxyType

log=logging.getLogger(__name__)

GROUP = -17391


class ScreenTransport:
    """Present the wheel's keyboard ABI using the already-owned PTB bot; no new client."""
    def __init__(self,app,adapter):
        self.app=app; self.adapter=adapter

    async def send(self,*args,**kwargs):
        return await self.adapter.send(*args,**kwargs)

    async def send_inline_keyboard(self,chat_id,text,buttons,callback_prefix,*,metadata=None):
        from telegram import InlineKeyboardButton, InlineKeyboardMarkup
        if callback_prefix not in ('trade','tradespot'): raise ValueError('unknown callback namespace')
        prefix=callback_prefix+':'; rows=[]
        for row in buttons:
            keys=[]
            for item in row:
                data=item['callback_data']; data=data if data.startswith(prefix) else prefix+data
                if len(data.encode())>64:raise ValueError('callback exceeds Telegram limit')
                keys.append(InlineKeyboardButton(item['text'],callback_data=data))
            if keys:rows.append(keys)
        thread=(metadata or {}).get('thread_id'); topic={'message_thread_id':int(thread)} if thread is not None else {}
        return await self.app.bot.send_message(chat_id=chat_id,text=text,reply_markup=InlineKeyboardMarkup(rows) if rows else None,**topic)


def allowed(adapter, msg, actor):
    if msg is None or actor is None or actor.is_bot or not actor.id:
        return False
    source = adapter._source_from_message_for_auth(msg)
    if source.chat_type not in ('dm','group','forum') or not source.chat_id:
        return False
    # Adapter-local allow lists can further restrict the runner decision. Never use
    # the permissive pairing/message prefilter as authority for financial actions.
    extra = adapter.config.extra or {}
    local = extra.get('allow_from' if source.chat_type=='dm' else 'group_allow_from')
    if local is not None:
        from plugins.platforms.telegram.adapter import _coerce_allow_set
        ids = _coerce_allow_set(local)
        if '*' not in ids and str(actor.id) not in ids: return False
    return adapter._is_sender_authorized(str(actor.id),chat_type=source.chat_type,
             chat_id=source.chat_id,thread_id=source.thread_id) is True


def mount(app, adapter, compose):
    from telegram.ext import ApplicationHandlerStop, CallbackQueryHandler, CommandHandler, MessageHandler, filters
    if adapter._app is not app or any(group <= GROUP for group in app.handlers):
        raise RuntimeError('unexpected/duplicate Telegram application registration')
    modules = None
    has_session = None
    transport = ScreenTransport(app,adapter)
    ready = False
    def active(context):
        return ready and adapter._app is app and context.application is app

    def command(desk):
        async def dispatch(update, context):
            msg = update.message
            try:
                if active(context) and msg and not msg.sender_chat and allowed(adapter,msg,msg.from_user):
                    await getattr(modules[desk],f'handle_{desk}_command')(transport,msg)
            except Exception as exc: log.warning('UniTrade command refused: %s',type(exc).__name__)
            raise ApplicationHandlerStop
        return dispatch

    async def callback(update, context):
        query = update.callback_query
        try:
            if active(context) and allowed(adapter,query.message,query.from_user):
                desk = query.data.split(':',1)[0]
                await getattr(modules[desk],f'handle_{desk}_callback')(transport,query,query.data)
        except Exception as exc: log.warning('UniTrade callback refused: %s',type(exc).__name__)
        raise ApplicationHandlerStop

    async def text(update, context):
        msg = update.message
        if not msg or msg.sender_chat or not allowed(adapter,msg,msg.from_user): return
        if has_session is None:return
        for desk in ('trade','tradespot'):
            if not has_session(desk,msg):continue
            if not active(context):raise ApplicationHandlerStop
            try:consumed=await getattr(modules[desk],f'handle_{desk}_text')(transport,msg)
            except Exception as exc:
                log.warning('UniTrade prompt refused: %s',type(exc).__name__);raise ApplicationHandlerStop
            if consumed:raise ApplicationHandlerStop
        # Dedicated earlier group; unused text still reaches the ordinary host handler.

    handlers = (CommandHandler('trade',command('trade')),CommandHandler('tradespot',command('tradespot')),
                CallbackQueryHandler(callback,pattern=r'^(trade|tradespot):'),
                MessageHandler(filters.UpdateType.MESSAGE & filters.TEXT & ~filters.COMMAND,text))
    for handler in handlers: app.add_handler(handler, group=GROUP)
    # The resolver reads the SAME module exports dispatch reads, not a copied handler map.
    if tuple(app.handlers[GROUP]) != handlers: raise RuntimeError('PTB route table differs')
    # Host isolates factory exceptions. Install closed namespace guards BEFORE any setup
    # that can fail; failed origin/health must not turn /trade into an agent prompt.
    selected, attest, has_session = compose()
    modules = MappingProxyType(dict(selected))
    if modules.keys() != {'trade','tradespot'}: raise ValueError('both Telegram receivers required')
    attest()
    ready = True
