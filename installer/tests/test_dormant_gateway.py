"""Only the opposite, quiescent gateway definition is ignored during enrollment."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase, mock

from installer import existing_hermes_inventory as inv, host_capabilities as caps

ACTIVE = dict(LoadState='loaded', ActiveState='active', SubState='running', UnitFileState='enabled', MainPID='746')
OFF = dict(LoadState='loaded', ActiveState='inactive', SubState='dead', UnitFileState='disabled', MainPID='0')

class Discovery(TestCase):
    def select(self, first, second):
        with mock.patch.object(caps,'unit',side_effect=[first,second]), mock.patch.object(caps.os,'geteuid',return_value=0):
            return caps.gateway_selection('unitrade')[0]

    def test_select_running_scope(self):
        self.assertEqual(self.select(ACTIVE,OFF),'system')
        self.assertEqual(self.select(OFF,ACTIVE),'user')

    def test_refuse_competitors(self):
        for row in (ACTIVE, OFF|{'MainPID':'23'}, OFF|{'UnitFileState':'enabled'}, OFF|{'ActiveState':'activating'}):
            self.assertIsNone(self.select(ACTIVE,row))

    def test_manager_inventory(self):
        row=OFF|dict(Id='hermes-gateway.service',MainPID=0,NeedDaemonReload=False)
        class Manager:
            def call_blocking(self, service,path,iface,method,signature,args,timeout):
                if method=='GetUnitFileState': return row['UnitFileState']
                if method=='GetUnit': return '/unit'
                return row[args[1]]
        def check(name=row['Id'], live_mask=False): inv.inactive(Manager(),name,live_mask,allow_dormant_gateway=True)
        check()
        with self.assertRaises(ValueError): check(live_mask=True)
        with self.assertRaises(ValueError): check('webtrade.service')
        row['MainPID']=123
        with self.assertRaises(ValueError): check()

    def test_residual_cgroup_still_refused(self):
        with TemporaryDirectory() as d:
            root=Path(d); name='hermes-gateway.service'; selected=root/'system.slice'/name; dormant=root/'user.slice'/name
            for p in (dormant,selected): p.mkdir(parents=True)
            (selected/'cgroup.procs').write_text('746\n'); row=SimpleNamespace(cgroup='/system.slice/'+name,pid=746)
            for populated in ('0','1'):
                (dormant/'cgroup.events').write_text('populated '+populated+'\n')
                if populated=='0': inv.check_groups(root,{selected,dormant},row,None,live=False)
                else:
                    with self.assertRaisesRegex(ValueError,'competing writer'): inv.check_groups(root,{selected,dormant},row,None,live=False)
