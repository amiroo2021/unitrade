from importlib.util import find_spec
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock

HERE = Path(__file__).resolve().parent
@unittest.skipUnless(find_spec('telegram'), 'PTB integration requires host interpreter')
class Routes(unittest.IsolatedAsyncioTestCase):
    async def test_namespaced_ingress_and_fallthrough(self):
        self.assertTrue((HERE/'unitrade_gateway/attach.py').exists(),'missing ingress')
        from unitrade_gateway.attach import mount
        from telegram import Update, User
        from telegram.ext import Application, TypeHandler
        app=Application.builder().token('1:offline').build()
        app.bot._bot_user=User(42,'bot',True,username='ourbot'); app._initialized=True
        adapter=NS(_app=app, config=NS(extra={}), _authorization_check=True,
            _source_from_message_for_auth=lambda msg:NS(chat_type='dm',chat_id=str(msg.chat.id),thread_id=None),
            _is_sender_authorized=lambda u,**kw:u=='7')
        calls=[]; core=[]
        def exported(desk,slot):
            async def method(adapter,obj,*args):
                calls.append((desk,slot));return slot!='text' or obj.text==desk
            return method
        modules={desk:NS(**{f'handle_{desk}_{slot}':exported(desk,slot) for slot in ('command','callback','text')}) for desk in ('trade','tradespot')}
        mount(app,adapter,lambda:(modules,lambda:None,lambda desk,msg:True))
        async def fallback(update,context):core.append(update.update_id)
        app.add_handler(TypeHandler(Update,fallback))
        def update(i,text,user=7,cb=False):
            actor=dict(id=user,first_name='who',is_bot=False); msg={'chat':{'id':100,'type':'private'},'from':actor,'date':123,'message_id':1,'text':text}
            if text.startswith('/'):msg['entities']=[{'type':'bot_command','offset':0,'length':len(text)}]
            return Update.de_json({'update_id':i,**({'callback_query':{'id':'cb','chat_instance':'x','from':actor,'message':msg,'data':text}} if cb else {'message':msg})}, app.bot)
        for args in [(1,'/trade@ourbot'),(2,'/tradespot'),(3,'trade:home',7,True),(4,'tradespot:home',7,True),(5,'trade'),(6,'tradespot'),(7,'unrelated'),(8,'/trade',8),(9,'tradespot:home',8,True),(10,'/trade@otherbot'),(11,'else:',7,True)]:
            await app.process_update(update(*args))
        self.assertEqual(calls, [('trade','command'),('tradespot','command'),('trade','callback'),('tradespot','callback'),('trade','text'),('trade','text'),('tradespot','text'),('trade','text'),('tradespot','text')]); self.assertEqual(core,[7,10,11])

    async def test_setup_failure_leaves_commands_and_callbacks_claimed(self):
        from unitrade_gateway.attach import mount
        from telegram import User,Update
        from telegram.ext import Application,TypeHandler
        app=Application.builder().token('1:offline').build();app._initialized=True
        app.bot._bot_user=User(42,'bot',True,username='ours');adapter=NS(_app=app)
        def refused():raise RuntimeError('backend refused')
        with self.assertRaisesRegex(RuntimeError,'backend refused'):mount(app,adapter,refused)
        fallback=AsyncMock();app.add_handler(TypeHandler(Update,fallback));actor=dict(id=3,first_name='u',is_bot=False)
        msg={'from':actor,'chat':{'id':3,'type':'private'},'date':123,'message_id':1,'text':'/trade','entities':[{'type':'bot_command','offset':0,'length':6}]}
        for body in [{'message':msg},{'callback_query':{'id':'cb','from':actor,'message':msg,'chat_instance':'t','data':'tradespot:home'}}]:
            await app.process_update(Update.de_json(dict(update_id=1,**body),app.bot))
        fallback.assert_not_awaited()

if __name__=='__main__':unittest.main()
