import {accounts} from './accounts.js'
import {createServer} from 'node:http'
import {readFileSync} from 'node:fs'
import {randomBytes} from 'node:crypto'
import {start} from './system.js'
import {pathToFileURL} from 'node:url'
import {check} from './core.js'

const permissions={
  lab:['issue','correct','rotate','revoke'],
  payer:['request','verify','export'],
  hospital:['preview','release'],
  patient:['grant','withdraw'],
  auditor:['audit','trust']
}
export async function serve(directory,port=0) {
  const system=await start(directory)
  const keys=Object.fromEntries(['demo',...Object.keys(permissions)].map(role=>[role,randomBytes(32).toString('hex')]))
  const auth=accounts(directory,keys)
  const external=process.env.PUBLIC_ORIGIN||process.env.RENDER_EXTERNAL_URL
  const files=new Map(['index.html','app.js','style.css'].map(file=>['/'+file,readFileSync(new URL('./public/'+file,import.meta.url))]))
  const server=createServer(async(req,res)=>{
    const host='127.0.0.1:'+server.address().port
    res.setHeader('Cache-Control','no-store')
    res.setHeader('X-Content-Type-Options','nosniff')
    res.setHeader('Content-Security-Policy',"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
    const origin=external||'http://'+host
    if(req.headers.host!==new URL(origin).host || (req.headers.origin && req.headers.origin!==origin)) return res.writeHead(403).end()
    if(req.url.startsWith('/auth/')) return auth.handle(req,res,origin)
    const url=req.url==='/'?'/index.html':req.url
    if(req.method==='GET' && files.has(url)) {
      const mime=url.endsWith('.js')?'text/javascript':url.endsWith('.css')?'text/css':'text/html'
      return res.writeHead(200,{'Content-Type':mime+'; charset=utf-8'}).end(files.get(url))
    }
    if(req.method!=='POST' || !url.startsWith('/api/')) return res.writeHead(404).end()
    const role=auth.identify(req.headers.authorization?.slice(7))
    if(!role) return res.writeHead(401).end()
    const action=url.slice(5)
    if(role!=='demo' && action!=='state' && !permissions[role].includes(action)) return res.writeHead(403).end()
    res.setHeader('Content-Type','application/json')
    try {
      const chunks=[]
      let size=0
      for await(const chunk of req) {
        size+=chunk.length
        check(size<=1000000,'Request too large')
        chunks.push(chunk)
      }
      const data=JSON.parse(Buffer.concat(chunks).toString())
      check(data && typeof data==='object' && !Array.isArray(data))
      if(action==='pause'||action==='flush') check(role==='demo')
      const result=await system.run(action,data)
      if(action==='state') {
        result.role=role
        if(!['demo','lab'].includes(role)) delete result.lab.rows
        if(['lab','auditor'].includes(role)) delete result.payer
      }
      res.end(JSON.stringify(result))
    } catch(error) {res.writeHead(400).end(JSON.stringify({error:error.message}))}
  })
  try {
    await new Promise((resolve,reject)=>server.once('error',reject).listen(port,external?'0.0.0.0':'127.0.0.1',resolve))
  } catch(error) {await system.close();throw error}
  return {base:external||'http://127.0.0.1:'+server.address().port,keys,close:async()=>{
    auth.close()
    server.close()
    await system.close()
  }}
}
if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) {
  const app=await serve('.local/live',Number(process.env.PORT||3080))
  for(const [role,key] of Object.entries(app.keys)) console.log(role,app.base+'/#'+key)
  process.once('SIGINT',()=>app.close())
}
