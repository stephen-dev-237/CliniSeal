import {check,open,hash,inclusion,tree} from './core.js'
import {commit,verifyRange} from './range.js'
export function trusted(packet,registry,issuer) {
  const key=registry.keys.find(k=>k.id===packet.body.keyId && k.issuer===issuer)
  check(key && !key.revoked && key.id===hash(key.publicKey),'Unknown or revoked key')
  return open(packet,key.publicKey)
}
export function inspect(packet,registry,expected,now=Date.now()) {
  const delivery=trusted(packet,registry,'hospital')
  const {certificate,authorization,disclosures}=delivery.evidence
  const cert=trusted(certificate,registry,expected.issuer)
  const grant=trusted(authorization,registry,'consent')
  check(cert.version===1 && cert.issuer===expected.issuer && cert.report===expected.report &&
    cert.subject===expected.subject && cert.encounter===expected.encounter && cert.revision===expected.revision &&
    hash(grant.policy)===hash(expected) && grant.root===cert.root && grant.id===delivery.releaseId &&
    grant.expires>delivery.released && grant.issued<=delivery.released,'Wrong scope or expired release')
  check(['exact','range'].includes(expected.mode) && disclosures.length===expected.fields.length && disclosures.length>0)
  const results=disclosures.map((d,i)=>{
    const {leaf}=d
    const field=expected.fields[i]
    check(leaf.code===field.code && leaf.unit===field.unit && leaf.scale===1000)
    inclusion(leaf,d.path,cert.root)
    if(expected.mode==='range') {
      check(Object.keys(d).sort().join()==='leaf,path,proof')
      verifyRange(leaf.commitment,d.proof,expected,hash([certificate,authorization,leaf]))
      return {...field,satisfied:true}
    }
    check(commit(d.value,d.secret)===leaf.commitment)
    return {...field,value:d.value/1000}
  })
  return {authenticity:'valid',currency:'unknown',authorizationAtRelease:'valid',
    grantWindow:grant.expires<=now?'expired':'open',trustAsOf:registry.asOf,revision:cert.revision,results}
}
export function audit(bundle,registry,previous,packet) {
  const head=trusted(bundle.head,registry,'audit')
  const witness=trusted(bundle.witness,registry,'witness')
  check(witness.checkpoint===hash(bundle.head) && head.size===bundle.events.length &&
    tree(bundle.events).root===head.root,'Invalid checkpoint')
  if(packet) {
    const event=trusted(bundle.received,registry,'payer')
    check(event.actor==='payer' && event.action==='received' && event.details.digest===hash(packet) &&
      event.details.id===packet.body.releaseId && bundle.events.includes(hash(bundle.received)),
      'Receipt missing from witnessed log')
  }
  if(previous) {
    const prior=trusted(previous,registry,'audit')
    check(prior.size<=head.size && tree(bundle.events.slice(0,prior.size)).root===prior.root,'History fork')
  }
  return head.size
}
export function snapshot(packet,pin) {
  const registry=open(packet,pin)
  check(registry.kind==='registry' && Array.isArray(registry.keys))
  return registry
}
