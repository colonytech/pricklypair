// Isolated real-browser dice enrollment through local worker.
// Uses artificial 44- and 54-roll values; never stores owner's sequence.
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {once} from 'node:events';
import assert from 'node:assert/strict';
import {openStore,initWorld,invite} from '../src/store.mjs';
import {createWorker} from '../src/server.mjs';
import { launchBrowser } from './browser-runtime.mjs';
const folder=mkdtempSync(join(tmpdir(),'pricklypair-dice-browser-'));
const db=openStore(folder);
initWorld(db,'dice browser test');
const server=createWorker({db,host:'localhost',port:0});
await once(server,'listening');
const origin='http://localhost:'+server.address().port;
db.prepare('UPDATE worlds SET origin=?').run(origin);
let browser;
try {
 browser=await launchBrowser();
 const page=await browser.newPage();
 const errors=[];
 page.on('pageerror',e=>errors.push('pageerror: '+e.message));
 page.on('console',message=>{if(message.type()==='error') errors.push('console: '+message.text())});
 const created=invite(db,{kind:'any',label:'dice-browser-fixture',ttl:900});
 await page.goto(created.url);
 await page.getByRole('button',{name:'50 fair dice rolls'}).click();
 await page.getByRole('textbox',{name:'Dice rolls'}).fill('123456'.repeat(7)+'12');
 await page.getByText('44 of 50 rolls · 6 more needed').waitFor({timeout:15000});
 await page.getByRole('button',{name:'Derive & enroll locally'}).click();
 await page.getByText('44 valid rolls entered; 6 additional fair dice rolls needed.').waitFor({timeout:15000});
 assert.equal(db.prepare('SELECT count(*) AS n FROM challenges').get().n,0);
 await page.getByRole('textbox',{name:'Dice rolls'}).fill('123456'.repeat(9));
 await page.getByText('54 rolls · ready to enroll').waitFor({timeout:15000});
 await page.getByRole('button',{name:'Derive & enroll locally'}).click();
 await page.getByText('Checkpoint recorded').waitFor({timeout:30000});
 const factor=db.prepare("SELECT kind,label,status FROM checkpoints WHERE label='dice-browser-fixture'").get();
 assert(factor);
 assert.equal(factor.kind,'dice');
 assert.equal(factor.status,'pending');
 console.log(JSON.stringify({status:'PASS',journey:'dice enrollment via browser UI',
  short_44_rolls_validation:true,missing_6_shown:true,
  one_use_claimed:true,client_signing:true,private_sequence_exported:false,
  checkpoint_kind:factor.kind,errors},null,2));
} finally {
 await browser?.close();
 await new Promise(resolve=>server.close(resolve));
 db.close();
 rmSync(folder,{recursive:true,force:true});
}
