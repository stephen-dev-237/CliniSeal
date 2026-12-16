import {DatabaseSync} from 'node:sqlite'
import {createServer} from 'node:http'
import {join} from 'node:path'
import {randomUUID} from 'node:crypto'
import {check,hash,tree,seal,open,keypair} from './core.js'
import {trusted,inspect,snapshot} from './verifier.js'
import {issue,ingest,fixture,disclose,scaled} from './reports.js'
import {allowed} from './policy.js'

const [role,directory]=process.argv.slice(2)
const db=new DatabaseSync(join(directory,role+'.sqlite'))
db.exec(`PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS objects(kind TEXT,id TEXT,value TEXT NOT NULL,PRIMARY KEY(kind,id));
CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, id TEXT UNIQUE, body TEXT, sent INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS dependencies(receipt TEXT PRIMARY KEY,root TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS by_root ON dependencies(root);`)
function get(kind,id='current') {
  const row=db.prepare('SELECT value FROM objects WHERE kind=? AND id=?').get(kind,id)
  return row && JSON.parse(row.value)
}
function all(kind) {
  return db.prepare('SELECT value FROM objects WHERE kind=? ORDER BY rowid').all(kind).map(row=>JSON.parse(row.value))
}
function add(kind,id,value) {
  db.prepare('INSERT INTO objects VALUES(?,?,?)').run(kind,id,JSON.stringify(value))
  return value
}
function set(kind,value) {
  db.prepare("INSERT INTO objects VALUES(?,'current',?) ON CONFLICT(kind,id) DO UPDATE SET value=excluded.value").run(kind,JSON.stringify(value))
  return value
}
let pair=get('identity') || set('identity',keypair())
const sign=body=>seal({...body,keyId:hash(pair.publicKey)},pair)
function emit(action,details) {
  const id=randomUUID()
  const event=sign({id,actor:role,action,details,time:Date.now()})
  db.prepare('INSERT INTO events(id,body) VALUES(?,?)').run(id,JSON.stringify(event))
  return event
}
function publish(rows,previous) {
  const revision=(previous?.revision||0)+1
  const record=issue(rows,revision,pair,role)
  add('report',String(revision),record)
  const cert=set('latest',record.certificate.body)
  emit(previous?'corrected':'issued',{root:cert.root,previous:previous?.root||null,revision})
  return cert
}
function lab(action,b,registry) {
  const latest=get('latest')
  if(action==='issue') {
    check(!latest,'Already issued')
    return publish(ingest(b.bundle||fixture()))
  }
  if(action==='state') return latest ? {latest,rows:get('report',String(latest.revision)).rows} : {}
  check(latest,'Issue a report first')
  if(action==='correct') {
    check(b.revision===latest.revision,'Stale edit')
    const rows=get('report',String(latest.revision)).rows
    const target=rows.find(r=>r.id===b.id)
    const value=scaled(b.value)
    check(target && value!==target.value,'Choose a different result')
    target.value=value
    return publish(rows,latest)
  }
  if(action==='status') return sign({challenge:b.challenge,root:b.root,current:b.root===latest.root,time:Date.now()})
  check(action==='prepare')
  const grant=trusted(b.authorization,registry,'consent')
  check(grant.root===latest.root && grant.expires>Date.now() && grant.policy.issuer===role,'Review latest revision')
  allowed(grant.policy)
  return get('preview',grant.id) || add('preview',grant.id,disclose(get('report',String(latest.revision)),b.authorization))
}
function consent(action,b,registry) {
  const request=trusted(b.request,registry,'payer')
  const {id,policy,root}=request
  allowed(policy)
  if(action==='grant') {
    check(Number.isSafeInteger(b.seconds) && b.seconds>=1 && b.seconds<=3600)
    const issued=Date.now()
    const grant=sign({id,policy,root,issued,expires:issued+b.seconds*1000,uses:1})
    add('grant',id,grant)
    emit('authorized',{id,root})
    return grant
  }
  const grant=get('grant',id)
  check(grant && hash(grant.body.policy)===hash(policy) && grant.body.root===root,'Missing authorization')
  if(action==='withdraw') {
    check(!get('used',id),'Already authorized for delivery')
    add('withdrawn',id,true)
    emit('withdrawn',{id})
    return true
  }
  check(!get('withdrawn',id) && grant.body.expires>Date.now(),'Grant withdrawn or expired')
  if(action==='read') return grant
  check(action==='consume' && b.digest)
  const used=get('used',id)
  if(used) {
    check(used.body.digest===b.digest,'Grant already used')
    return used
  }
  emit('consumed',{id,digest:b.digest})
  return add('used',id,sign({id,digest:b.digest,at:Date.now()}))
}
function hospital(action,b,registry) {
  if(action==='lookup') return get('release',b.id)||null
  const {evidence}=b
  const {id,policy}=trusted(evidence.authorization,registry,'consent')
  const digest=hash(evidence)
  const packet=sign({releaseId:id,evidence,released:Date.now()})
  if(action==='preview') {
    allowed(policy)
    const summary=inspect(packet,registry,policy)
    return {id,digest,summary}
  }
  check(action==='release')
  const used=trusted(b.used,registry,'consent')
  check(used.id===id && used.digest===digest)
  const prior=get('release',id)
  if(prior) {
    check(hash(prior.body.evidence)===digest)
    return prior
  }
  check(packet.body.released<evidence.authorization.body.expires,'Expired approval')
  emit('released',{id,digest,root:evidence.certificate.body.root})
  return add('release',id,packet)
}
function payer(action,b,registry) {
  if(action==='proof') return get('received',b.id)
  if(action==='request') {
    allowed(b.policy)
    const id=b.id
    const prior=get('request',id)
    if(prior) {
      check(hash(prior.body.policy)===hash(b.policy) && prior.body.root===b.root,'Conflicting retry')
      return prior
    }
    emit('requested',{id,root:b.root})
    return add('request',id,sign({id,policy:b.policy,root:b.root}))
  }
  if(action==='lookup') return get('request',b.id)
  if(action==='state') return {requests:all('request'),receipts:all('receipt').map(packet=>{
    const {releaseId:id,evidence}=packet.body
    const {root,revision}=evidence.certificate.body
    return {id,revision,review:!!get('obsolete',root),mode:evidence.authorization.body.policy.mode}
  })}
  if(action==='receipt') return get('receipt',b.id)
  if(action==='invalidate') {
    const event=trusted(b.event,registry,b.event.body.actor)
    check(['lab','lab2'].includes(event.actor) && event.action==='corrected')
    const root=event.details.previous
    if(!get('obsolete',root)) {
      add('obsolete',root,event.id)
      const affected=db.prepare('SELECT receipt FROM dependencies WHERE root=?').all(root)
      emit('review',{root,affected})
    }
    return true
  }
  check(action==='receive')
  const id=b.packet.body.releaseId
  const prior=get('receipt',id)
  if(prior) {
    check(hash(prior)===hash(b.packet))
    return true
  }
  const request=get('request',id).body
  inspect(b.packet,registry,request.policy)
  check(request.root===b.packet.body.evidence.certificate.body.root)
  add('receipt',id,b.packet)
  db.prepare('INSERT INTO dependencies VALUES(?,?)').run(id,request.root)
  add('received',id,emit('received',{id,digest:hash(b.packet)}))
  return true
}
function log(action,b,registry) {
  if(role==='witness') {
    const head=trusted(b.head,registry,'audit')
    const previous=get('checkpoint')
    check(head.size===b.events.length && tree(b.events).root===head.root)
    if(previous) check(head.size>=previous.size && tree(b.events.slice(0,previous.size)).root===previous.root,'History fork')
    set('checkpoint',head)
    return sign({checkpoint:hash(b.head)})
  }
  if(action==='append') {
    const ev=trusted(b.event,registry,b.event.body.actor)
    const digest=hash(b.event)
    if(!get('digest',ev.id)) add('digest',ev.id,digest)
    check(get('digest',ev.id)===digest)
    return true
  }
  const events=all('digest')
  check(events.length,'No events yet')
  return {events,head:sign({size:events.length,root:tree(events).root})}
}
function dispatch(action,b) {
  if(action==='key') return pair.publicKey
  if(action==='rotate') {
    check(['lab','lab2'].includes(role))
    const next=keypair()
    set('identity',next)
    return next.publicKey
  }
  if(action==='pending') return db.prepare('SELECT body FROM events WHERE sent=0 ORDER BY seq').all().map(r=>JSON.parse(r.body))
  if(action==='ack') {
    db.prepare('UPDATE events SET sent=1 WHERE id=?').run(b.id)
    return true
  }
  if(role==='registry') {
    if(action==='register') {
      const id=hash(b.publicKey)
      if(!get('key',id)) add('key',id,{id,issuer:b.issuer,publicKey:b.publicKey})
    }
    if(action==='revoke') {
      check(get('key',b.id))
      if(!get('revoked',b.id)) add('revoked',b.id,true)
    }
    return sign({kind:'registry',asOf:Date.now(),keys:all('key').map(k=>({...k,revoked:!!get('revoked',k.id)}))})
  }
  const registry=snapshot(b.trust,registryPin)
  const handler={lab,lab2:lab,consent,hospital,payer,audit:log,witness:log}[role]
  return handler(action,b,registry)
}
let registryPin
process.once('message',({controller,pin})=>{
  registryPin=pin
  const server=createServer(async(req,res)=>{
    try {
      check(req.method==='POST')
      let raw=''
      for await(const chunk of req) {
        raw+=chunk
        check(raw.length<2000000)
      }
      const cmd=open(JSON.parse(raw),controller)
      check(cmd.role===role && Math.abs(Date.now()-cmd.time)<60000)
      db.exec('BEGIN IMMEDIATE')
      try {
        db.prepare("DELETE FROM objects WHERE kind='nonce' AND CAST(value AS INTEGER)<?").run(Date.now()-60000)
        add('nonce',cmd.nonce,cmd.time)
        const result=dispatch(cmd.action,cmd.data)
        db.exec('COMMIT')
        res.end(JSON.stringify(seal({nonce:cmd.nonce,result:result??null},pair)))
        if(cmd.action==='rotate') pair=get('identity')
      } catch(error) {
        db.exec('ROLLBACK')
        throw error
      }
    } catch(error) {res.writeHead(400).end(error.message)}
  })
  server.listen(0,'127.0.0.1',()=>process.send({port:server.address().port,key:pair.publicKey}))
})
process.on('disconnect',()=>process.exit())
