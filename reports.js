import {check,hash,tree,seal} from './core.js'
import {commit,salt,prove} from './range.js'
export function scaled(input) {
  const match=/^(0|[1-9]\d{0,3})(?:\.(\d{1,3}))?$/.exec(String(input))
  check(match,'Expected a nonnegative decimal with up to three fractional digits')
  return Number(match[1])*1000+Number((match[2]||'').padEnd(3,'0'))
}
export function fixture() {
  const observations=Array.from({length:100},(_,i)=>{
    const [code,unit,value]=i===0?['1558-6','mg/dL',124]:i===1?['4548-4','%',6.4]:['718-7','g/dL',12+i%5]
    return {resourceType:'Observation',id:'obs-'+i,status:'final',subject:{reference:'Patient/PT-1042'},
      effectiveDateTime:new Date(Date.UTC(2026,0,1,0,i)).toISOString(),
      code:{coding:[{system:'http://loinc.org',code}]},valueQuantity:{value,system:'http://unitsofmeasure.org',code:unit}}
  })
  const report={resourceType:'DiagnosticReport',id:'R-1',status:'final',subject:{reference:'Patient/PT-1042'},
    encounter:{reference:'Encounter/EN-5820'},performer:[{reference:'Organization/lab'}],
    result:observations.map(o=>({reference:'Observation/'+o.id}))}
  return {resourceType:'Bundle',type:'collection',entry:[report,...observations].map(resource=>({resource}))}
}
export function ingest(bundle) {
  check(bundle.resourceType==='Bundle' && bundle.type==='collection' && bundle.entry.length<=501)
  const resources=bundle.entry.map(x=>x.resource)
  const reports=resources.filter(x=>x.resourceType==='DiagnosticReport')
  const report=reports[0]
  check(reports.length===1 && report.status==='final' && report.performer.length===1 &&
    report.performer[0].reference==='Organization/lab' && report.subject.reference==='Patient/PT-1042' &&
    report.encounter.reference==='Encounter/EN-5820' && report.result.length===resources.length-1)
  const observations=new Map(resources.filter(o=>o.resourceType==='Observation').map(o=>['Observation/'+o.id,o]))
  check(observations.size===report.result.length && new Set(report.result.map(x=>x.reference)).size===observations.size)
  return report.result.map(({reference})=>{
    const o=observations.get(reference)
    check(o && /^[A-Za-z0-9.-]{1,64}$/.test(o.id) && o.status==='final' && !o.component && !o.hasMember &&
      !o.modifierExtension && o.subject.reference===report.subject.reference && o.code.coding.length===1 &&
      Number.isFinite(Date.parse(o.effectiveDateTime)))
    const coding=o.code.coding[0], quantity=o.valueQuantity
    const units=new Map([['1558-6','mg/dL'],['4548-4','%'],['718-7','g/dL']])
    check(coding.system==='http://loinc.org' && units.has(coding.code) && !quantity.comparator &&
      quantity.system==='http://unitsofmeasure.org' && quantity.code===units.get(coding.code) &&
      typeof quantity.value==='number','Unsupported LOINC or UCUM quantity')
    return {id:o.id,code:coding.code,unit:quantity.code,collected:o.effectiveDateTime,value:scaled(quantity.value)}
  })
}
export function issue(rows,revision,pair,issuer='lab') {
  const secrets=rows.map(()=>salt())
  const leaves=rows.map(({value,...meta},i)=>({...meta,scale:1000,commitment:commit(value,secrets[i])}))
  const {root,paths}=tree(leaves)
  const certificate=seal({version:1,issuer,keyId:hash(pair.publicKey),issuedAt:Date.now(),
    subject:'PT-1042',encounter:'EN-5820',report:'R-1',revision,root},pair)
  return {certificate,rows,secrets,leaves,paths}
}
export function disclose(record,authorization) {
  const {certificate,rows,secrets,leaves,paths}=record
  const {policy}=authorization.body
  const disclosures=policy.fields.map(({code,unit})=>{
    const indices=leaves.flatMap((l,i)=>l.code===code && l.unit===unit?[i]:[])
    check(indices.length===1,'Absent or ambiguous observation')
    const i=indices[0], leaf=leaves[i], path=paths[i]
    const value=rows[i].value
    if(policy.mode==='range') {
      const proof=prove(value,secrets[i],policy,hash([certificate,authorization,leaf]))
      return {leaf,path,proof}
    }
    return {leaf,path,value,secret:secrets[i]}
  })
  return {certificate,authorization,disclosures}
}
