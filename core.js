import { createHash, generateKeyPairSync, createPublicKey, sign, verify } from 'node:crypto'
export function check(condition, message = 'Invalid evidence') {
  if (!condition) throw new Error(message)
}
export function canonical(value) {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']'
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}'
  }
  check(value === null || ['string','boolean'].includes(typeof value) || Number.isFinite(value), 'Unsupported JSON value')
  return JSON.stringify(value)
}
export const hash = value => createHash('sha256').update(canonical(value)).digest('hex')
export function keypair() {
  const pair = generateKeyPairSync('ed25519')
  return { secret: pair.privateKey.export({format:'pem',type:'pkcs8'}),
    publicKey: pair.publicKey.export({format:'pem',type:'spki'}) }
}
export function seal(body, pair) {
  return {body, signature:sign(null, Buffer.from(canonical(body)), pair.secret).toString('base64url')}
}
export function open(packet, key) {
  check(key && createPublicKey(key).asymmetricKeyType === 'ed25519', 'Untrusted key')
  const bytes = Buffer.from(packet.signature,'base64url')
  check(bytes.toString('base64url') === packet.signature &&
    verify(null,Buffer.from(canonical(packet.body)),key,bytes), 'Invalid signature')
  return packet.body
}
const parent = (left,right) => hash(['node',left,right])
export function tree(leaves) {
  check(leaves.length > 0)
  let row = leaves.map(value => hash(['leaf',value]))
  const paths = leaves.map(() => [])
  for (let width=1; row.length>1; width*=2) {
    paths.forEach((path,index) => {
      const i = Math.floor(index/width)
      if (row[i^1]) path.push([i%2,row[i^1]])
    })
    const next = []
    for (let i=0;i<row.length;i+=2) next.push(row[i+1] ? parent(row[i],row[i+1]) : row[i])
    row = next
  }
  return {root:row[0],paths}
}
export function inclusion(leaf,path,root) {
  check(Array.isArray(path) && path.length<=64)
  const computed = path.reduce((current,[side,sibling]) => {
    check([0,1].includes(side) && /^[a-f0-9]{64}$/.test(sibling))
    return side ? parent(sibling,current) : parent(current,sibling)
  },hash(['leaf',leaf]))
  check(computed === root,'Merkle path mismatch')
}
