import test from 'node:test'
import assert from 'node:assert/strict'
import {join} from 'node:path'
import {mkdtempSync,rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {execFileSync} from 'node:child_process'
import {start,save} from './system.js'
import {serve} from './server.js'
import {ingest,fixture,scaled} from './reports.js'
import {check,tree,inclusion,hash} from './core.js'
import {inspect,audit,snapshot} from './verifier.js'
import {prove,verifyRange,commit,salt} from './range.js'
function temp(t) {
  const path=mkdtempSync(join(tmpdir(),'cs-run-'))
  t.after(()=>rmSync(path,{recursive:true,force:true,maxRetries:10,retryDelay:100}))
  return path
}
test('FHIR subset, decimal precision, duplicate references, unsupported units',()=>{
  assert.equal(ingest(fixture()).length,100)
  assert.equal(scaled('0.101'),101)
  for(const x of ['0.0001',-1,Infinity,'1e2']) assert.throws(()=>scaled(x))
  const bundle=fixture()
  bundle.entry[1].resource.valueQuantity.code='%'
  assert.throws(()=>ingest(bundle))
  const duplicate=fixture()
  duplicate.entry[0].resource.result[0]=duplicate.entry[0].resource.result[1]
  assert.throws(()=>ingest(duplicate))
})
test('Merkle paths for odd and even trees, mutations rejected',()=>{
  for(let n=1;n<=101;n+=5) {
    const leaves=Array.from({length:n},(_,i)=>hash([i,n]))
    const {root,paths}=tree(leaves)
    leaves.forEach((leaf,i)=>inclusion(leaf,paths[i],root))
    assert.throws(()=>inclusion('changed',paths[0],root))
  }
})
test('Proof binds both limits, the commitment and the context',()=>{
  const secret=salt(),policy={min:10,max:12}
  for(const value of [10,12]) {
    const proof=prove(value,secret,policy,'a')
    const c=commit(value,secret)
    verifyRange(c,proof,policy,'a')
    assert.throws(()=>verifyRange(c,proof,policy,'b'))
    assert.throws(()=>verifyRange(commit(11,secret),proof,policy,'a'))
    assert.throws(()=>verifyRange(c,proof,{min:10,max:11},'a'))
  }
  assert.throws(()=>prove(13,secret,policy,'a'))
})
test('Institutional HTTP roles, signed releases and real hidden-value workflow',async t=>{
  const path=temp(t)
  const app=await serve(path)
  try {
    async function send(role,action,data={},status=200) {
      const response=await fetch(app.base+'/api/'+action,{method:'POST',headers:{authorization:'Bearer '+app.keys[role]},body:JSON.stringify(data)})
      const text=await response.text()
      assert.equal(response.status,status,text.slice(0,160))
      return response.ok?JSON.parse(text):null
    }
    await send('payer','issue',{},403)
    await send('unknown','issue',{},401)
    await send('lab','issue',{bundle:fixture()})
    assert.equal((await send('payer','state')).lab.rows,undefined)
    const {body:{id}}=await send('payer','request',{mode:'range'})
    await send('hospital','preview',{id},400)
    await send('patient','grant',{id})
    const preview=await send('hospital','preview',{id})
    await send('hospital','release',{id,digest:'wrong'},400)
    const packet=await send('hospital','release',preview)
    assert.deepEqual(await send('hospital','release',preview),packet)
    assert.equal(packet.body.evidence.disclosures[0].value,undefined)
    assert.equal(packet.body.evidence.disclosures[0].secret,undefined)
    const verified=await send('payer','verify',{id})
    assert.equal(verified.results[0].satisfied,true)
    assert.equal(verified.currency,'current')
    await send('lab','correct',{revision:1,id:'obs-0',value:151})
    await send('demo','flush')
    assert.equal((await send('payer','state')).payer.receipts[0].review,true)
    assert.equal((await send('payer','verify',{id})).currency,'superseded')
    const {body:next}=await send('payer','request',{mode:'range'})
    await send('patient','grant',{id:next.id})
    await send('hospital','preview',{id:next.id},400)
  } finally {await app.close()}
})
test('Interrupted delivery, retry, recovery, consent, audit, key rotation and offline CLI',async t=>{
  const path=temp(t)
  let system=await start(path,{automatic:false})
  const run=(...args)=>system.run(...args)
  try {
    await run('issue')
    await run('issue',{lab:'lab2'})
    const exact={mode:'exact',id:'claim-a'}
    const request=await run('request',exact)
    assert.deepEqual(await run('request',exact),request)
    await assert.rejects(run('request',{...exact,mode:'range'}))
    await run('grant',exact)
    const preview=await run('preview',exact)
    await run('pause',{paused:true})
    await run('release',preview)
    assert.equal((await run('state')).payer.receipts.length,0)
    await run('pause',{paused:false})
    await assert.rejects(run('flush',{interrupt:true}),/Interrupted/)
    await system.close()
    system=await start(path,{automatic:false})
    await run('release',preview)
    assert.equal((await run('state')).payer.receipts.length,1)
    const bundle=await run('export',exact)
    const registry=snapshot(bundle.trust,bundle.pin)
    assert.equal(inspect(bundle.packet,registry,bundle.policy).currency,'unknown')
    assert.throws(()=>inspect(bundle.packet,registry,{...bundle.policy,recipient:'elsewhere'}))
    const altered=structuredClone(bundle.packet)
    altered.body.evidence.disclosures[0].value++
    assert.throws(()=>inspect(altered,registry,bundle.policy))
    save(bundle,path)
    const output=execFileSync(process.execPath,['verify.js',...['receipt.json','trust.json','registry.pem','policy.json'].map(f=>join(path,f))])
    assert.equal(JSON.parse(output).verification.results.length,2)
    const withdrawn={mode:'exact',id:'withdrawn'}
    await run('request',withdrawn)
    await run('grant',withdrawn)
    await run('withdraw',withdrawn)
    await assert.rejects(run('preview',withdrawn))
    const expiring={mode:'exact',id:'expiring'}
    await run('request',expiring)
    await run('grant',{...expiring,seconds:1})
    await new Promise(resolve=>setTimeout(resolve,1100))
    await assert.rejects(run('preview',expiring),/expired/)
    const missingEvent=structuredClone(bundle.log)
    missingEvent.received.body.details.digest='different'
    assert.throws(()=>audit(missingEvent,registry,undefined,bundle.packet))
    const stale={mode:'exact',id:'stale'}
    await run('request',stale)
    await run('grant',stale)
    const decision=await run('preview',stale)
    const {previous}=await run('rotate')
    assert.equal((await run('verify',exact)).currency,'current')
    await run('correct',{revision:1,id:'obs-1',value:'6.31'})
    await assert.rejects(run('release',decision))
    await assert.rejects(run('correct',{revision:1,id:'obs-1',value:5}))
    await run('flush')
    assert.equal((await run('verify',exact)).currency,'superseded')
    const log=await run('audit')
    check(audit(log,registry,bundle.log.head)>bundle.log.events.length)
    log.events[0]='changed'
    assert.throws(()=>audit(log,registry))
    await run('revoke',{id:previous})
    await assert.rejects(run('verify',exact),/revoked/)
    assert.equal((await run('state',{lab:'lab2'})).lab.latest.revision,1)
  } finally {await system.close()}
})

