import { bcs } from '@mysten/sui/bcs';
import fs from 'node:fs';
const sender='0x'+'00'.repeat(31)+'01';
const kind={ProgrammableTransaction:{inputs:[{Pure:{bytes:'AQ=='}}],commands:[]}};
const data={V1:{kind,sender,gasData:{payment:[],owner:sender,price:1000,budget:100000000},expiration:{ValidDuring:{minEpoch:1318,maxEpoch:1319,minTimestamp:null,maxTimestamp:null,chain:'11111111111111111111111111111111',nonce:0}}}};
for(const [file,bytes] of [['kind',bcs.TransactionKind.serialize(kind).toBytes()],['txdata',bcs.TransactionData.serialize(data).toBytes()]]) fs.writeFileSync(file+'.b64',Buffer.from(bytes).toString('base64')+'\n');
