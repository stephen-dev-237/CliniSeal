import {fixture,ingest,issue} from './reports.js'
import {tree,inclusion,keypair} from './core.js'
import {commit,salt,prove,verifyRange} from './range.js'
function measure(label,count,task) {
  const times=[]
  for(let i=0;i<count;i++) {
    const start=performance.now()
    task(i)
    times.push(performance.now()-start)
  }
  times.sort((a,b)=>a-b)
  const percentile=p=>times[Math.ceil(count*p)-1].toFixed(2)
  console.log(label,{samples:count,p50_ms:percentile(.50),p95_ms:percentile(.95),p99_ms:percentile(.99)})
}
const rows=ingest(fixture()), pair=keypair()
measure('100-observation issuance',3,()=>issue(rows,1,pair))
for(const size of [1000,10000,100000]) {
  const leaves=Array.from({length:size},(_,i)=>i)
  const start=performance.now()
  const {root,paths}=tree(leaves)
  console.log(size,'leaves, build ms:',(performance.now()-start).toFixed(2))
  measure('Inclusion',1000,i=>inclusion(i,paths[i],root))
}
const secret=salt(),c=commit(124000,secret),policy={min:100000,max:150000}
console.time('Range generation')
const proof=prove(124000,secret,policy,'bench')
console.timeEnd('Range generation')
console.time('Range verification')
verifyRange(c,proof,policy,'bench')
console.timeEnd('Range verification')
console.log('Proof bytes',Buffer.byteLength(JSON.stringify(proof)))
