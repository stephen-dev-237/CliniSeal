import {fork} from 'node:child_process'
import {mkdirSync,writeFileSync,existsSync,readFileSync} from 'node:fs'
import {join} from 'node:path'
import {randomUUID} from 'node:crypto'
import {check,hash,open,seal,keypair} from './core.js'
import {policyFor} from './policy.js'
import {snapshot,inspect,trusted,audit} from './verifier.js'
const actors=['lab','lab2','hospital','payer','consent','audit','witness']
export async function start(directory,{automatic=true}={}) {
  mkdirSync(directory,{recursive:true,mode:0o700})
  const controller=keypair(), services=new Map(), children=[]
  let pin,trust,interval,offline=false,tail=Promise.resolve()
  async function close() {
    clearInterval(interval)
    await Promise.all(children.filter(child=>child.exitCode===null && !child.signalCode).map(child=>new Promise(resolve=>{
      child.once('exit',resolve)
      child.kill()
    })))
  }
  function spawn(role) {
    return new Promise((resolve,reject)=>{
      const child=fork(new URL('./service.js',import.meta.url),[role,directory],{execArgv:[]})
      children.push(child)
      child.once('error',reject)
      child.once('exit',()=>reject(Error(role+' exited')))
      child.once('message',service=>{services.set(role,service);resolve()})
      child.send({controller:controller.publicKey,pin})
    })
  }
  async function call(role,action,data={}) {
    const service=services.get(role)
    const nonce=randomUUID()
    const command={role,action,nonce,time:Date.now(),data:{...data,trust:trust||null}}
    const response=await fetch('http://127.0.0.1:'+service.port,{
      method:'POST',body:JSON.stringify(seal(command,controller)),signal:AbortSignal.timeout(60000)})
    if(!response.ok) throw Error(await response.text())
    const reply=open(await response.json(),service.key)
    check(reply.nonce===nonce)
    return reply.result
  }
  function update(packet) {
    snapshot(packet,pin)
    trust=packet
  }
  async function flush(interrupt=false) {
    if(offline) return
    for(const actor of ['lab','lab2','hospital','consent','payer']) {
      for(const event of await call(actor,'pending')) {
        if(event.body.action==='corrected') await call('payer','invalidate',{event})
        if(event.body.action==='released') {
          const packet=await call('hospital','lookup',{id:event.body.details.id})
          await call('payer','receive',{packet})
        }
        await call('audit','append',{event})
        if(interrupt) throw Error('Interrupted before acknowledgement')
        await call(actor,'ack',{id:event.body.id})
      }
    }
  }
  async function checkpoint() {
    const log=await call('audit','head')
    log.witness=await call('witness','sign',log)
    audit(log,snapshot(trust,pin))
    return log
  }
  async function execute(action,b) {
    const lab=b.lab||'lab'
    check(['lab','lab2'].includes(lab))
    if(action==='pause') {offline=!!b.paused;return offline}
    if(action==='flush') {await flush(b.interrupt);return true}
    if(action==='audit') {await flush();return checkpoint()}
    if(action==='issue'||action==='correct') return call(lab,action,b)
    if(action==='state') return {lab:await call(lab,'state'),payer:await call('payer','state'),offline}
    if(action==='rotate') {
      const service=services.get(lab)
      const previous=hash(service.key)
      const next=await call(lab,'rotate')
      service.key=next
      update(await call('registry','register',{issuer:lab,publicKey:next}))
      return {previous,current:hash(next)}
    }
    if(action==='revoke') {
      await flush()
      const key=trust.body.keys.find(k=>k.id===b.id)
      check(key?.issuer===lab && key.id!==hash(services.get(lab).key),'Select a retired laboratory key')
      update(await call('registry','revoke',{id:b.id}))
      return true
    }
    if(action==='trust') {
      update(await call('registry','snapshot'))
      return {trust,pin}
    }
    const id=b.id||randomUUID()
    check(typeof id==='string' && /^[a-zA-Z0-9-]{1,80}$/.test(id))
    if(action==='request') {
      const {latest}=await call(lab,'state')
      check(latest,'Issue a report first')
      return call('payer','request',{id,policy:policyFor(latest,b.mode),root:latest.root})
    }
    const request=await call('payer','lookup',{id})
    check(request,'Unknown request')
    const {policy,root}=request.body
    const issuer=policy.issuer
    if(action==='grant'||action==='withdraw') return call('consent',action,{request,seconds:b.seconds??900})
    if(action==='preview'||action==='release') {
      const prior=await call('hospital','lookup',{id})
      if(prior) {
        check(action==='release' && hash(prior.body.evidence)===b.digest,'Already released or different preview')
        await flush()
        return prior
      }
      const authorization=await call('consent','read',{request})
      const evidence=await call(issuer,'prepare',{authorization})
      if(action==='preview') return call('hospital','preview',{evidence})
      const digest=hash(evidence)
      check(digest===b.digest,'Preview changed')
      const used=await call('consent','consume',{request,digest})
      const packet=await call('hospital','release',{used,evidence})
      await flush()
      return packet
    }
    const packet=await call('payer','receipt',{id})
    check(packet,'Receipt pending')
    if(action==='export') {
      await flush()
      const log=await checkpoint()
      log.received=await call('payer','proof',{id})
      check(log.received && log.events.includes(hash(log.received)),'Awaiting audit delivery')
      return {packet,log,policy,trust,pin}
    }
    check(action==='verify')
    const registry=snapshot(trust,pin)
    const result=inspect(packet,registry,policy)
    if(!b.offline) {
      const challenge=randomUUID(), start=Date.now()
      try {
        const signed=await call(issuer,'status',{challenge,root})
        const status=trusted(signed,registry,issuer)
        check(status.challenge===challenge && status.root===root && status.time>=start && Date.now()-start<15000)
        result.currency=status.current?'current':'superseded'
      } catch {result.currency='unknown'}
    }
    return result
  }
  function run(action,data={}) {
    const task=tail.then(()=>execute(action,data))
    tail=task.catch(()=>{})
    return task
  }
  try {
    await spawn('registry')
    pin=services.get('registry').key
    const path=join(directory,'registry.pem')
    if(existsSync(path)) check(readFileSync(path,'utf8')===pin,'Registry pin changed')
    else writeFileSync(path,pin,{flag:'wx'})
    await Promise.all(actors.map(spawn))
    for(const issuer of actors) update(await call('registry','register',{issuer,publicKey:services.get(issuer).key}))
    await flush()
    if(automatic) {
      let running=false
      interval=setInterval(async()=>{
        if(running) return
        running=true
        try {await run('flush')} catch(error) {console.error('Retry pending:',error.message)}
        finally {running=false}
      },2000)
    }
    return {run,close}
  } catch(error) {close();throw error}
}
export function save(bundle,directory) {
  mkdirSync(directory,{recursive:true})
  const {packet,log,policy,trust,pin}=bundle
  for(const [file,value] of Object.entries({'receipt.json':{packet,log},'trust.json':trust,'policy.json':policy}))
    writeFileSync(join(directory,file),JSON.stringify(value,null,2))
  writeFileSync(join(directory,'registry.pem'),pin)
}
