// Experimental Pedersen range proof in the prime-order subgroup of MODP group 14.
// Each weighted bit proves knowledge of one of two discrete logs (Schnorr OR).
import { getDiffieHellman, randomBytes, createHash } from 'node:crypto'
import { check, hash } from './core.js'
const integer = bytes => BigInt('0x'+bytes.toString('hex'))
const prime = integer(getDiffieHellman('modp14').getPrime())
const order = (prime-1n)/2n
const generator = 2n
const mod = x => ((x%order)+order)%order
const mul = (x,y) => x*y%prime
function power(base, exponent) {
  let result=1n
  for (let n=mod(exponent); n; n>>=1n) {
    if (n&1n) result=mul(result,base)
    base=mul(base,base)
  }
  return result
}
const seed = integer(createHash('shake256',{outputLength:256}).update('CliniSeal/blinding/base').digest())
const blind = mul(seed,seed)
const hex = x => x.toString(16)
const random = () => integer(randomBytes(288))%order
export const salt = () => hex(random())
function parse(s,limit) {
  check(typeof s==='string' && /^(0|[1-9a-f][0-9a-f]{0,511})$/.test(s))
  const x=BigInt('0x'+s)
  check(x<limit)
  return x
}
function element(s) {
  const x=parse(s,prime)
  check(x>0n && power(x,order-1n)*x%prime===1n)
  return x
}
export function commit(value,secret) {
  check(Number.isSafeInteger(value) && value>=0 && value<=9999999)
  return hex(mul(power(generator,BigInt(value)),power(blind,parse(secret,order))))
}
function challenge(context,points) {
  return BigInt('0x'+hash(['CS-range-1',context,points.map(hex)]))
}
function simulate(statement,challenge,response) {
  return mul(power(blind,response),power(statement,-challenge))
}
function proveSide(distance,opening,bits,context) {
  let remaining=opening
  return Array.from({length:bits},(_,i)=>{
    const weight=1n<<BigInt(i)
    const bit=Number((BigInt(distance)/weight)%2n)
    const r=i===bits-1 ? remaining : random()
    remaining=mod(remaining-r)
    const point=mul(power(blind,r),power(generator,BigInt(bit)*weight))
    const statements=[point,mul(point,power(generator,-weight))]
    const nonce=random()
    const e=[random(),random()], z=[random(),random()]
    const t=statements.map((y,j)=>j===bit ? power(blind,nonce) : simulate(y,e[j],z[j]))
    e[bit]=mod(challenge([context,i,hex(point)],t)-e[1-bit])
    z[bit]=mod(nonce+e[bit]*r)
    return [point,...e,...z].map(hex)
  })
}
function width({min,max}) {
  check(Number.isSafeInteger(min) && Number.isSafeInteger(max) && min>=0 && min<=max && max<=9999999)
  return Math.max(1,Math.ceil(Math.log2(max-min+1)))
}
export function prove(value,secret,policy,binding) {
  const bits=width(policy)
  check(value>=policy.min && value<=policy.max,'Predicate unsatisfied')
  const r=parse(secret,order)
  return [proveSide(value-policy.min,r,bits,[binding,0]),proveSide(policy.max-value,mod(-r),bits,[binding,1])]
}
export function verifyRange(commitment,proof,policy,binding) {
  const bits=width(policy)
  const c=element(commitment)
  const targets=[mul(c,power(generator,-BigInt(policy.min))),mul(power(c,-1n),power(generator,BigInt(policy.max)))]
  check(Array.isArray(proof) && proof.length===2)
  proof.forEach((side,k)=>{
    check(Array.isArray(side) && side.length===bits)
    let product=1n
    side.forEach((row,i)=>{
      check(Array.isArray(row) && row.length===5)
      const point=element(row[0])
      const [a,b,u,v]=row.slice(1).map(s=>parse(s,order))
      const other=mul(point,power(generator,-(1n<<BigInt(i))))
      const t=[simulate(point,a,u),simulate(other,b,v)]
      check(mod(a+b)===challenge([[binding,k],i,row[0]],t),'Invalid range proof')
      product=mul(product,point)
    })
    check(product===targets[k],'Proof commitment mismatch')
  })
}
