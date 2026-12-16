import {readFileSync} from 'node:fs'
import {snapshot,inspect,audit} from './verifier.js'
const read=path=>JSON.parse(readFileSync(path,'utf8'))
try {
  const [receipt,trust,pin,policy]=process.argv.slice(2)
  if(!policy) throw Error('Usage: node verify.js receipt.json trust.json registry.pem policy.json')
  const registry=snapshot(trust==="embedded"?read(receipt).trust:read(trust),readFileSync(pin,'utf8'))
  const bundle=read(receipt)
  console.log(JSON.stringify({verification:inspect(bundle.packet,registry,read(policy)),
    witnessedEvents:audit(bundle.log,registry,undefined,bundle.packet)},null,2))
} catch(error) {
  console.error(error.message)
  process.exitCode=1
}

