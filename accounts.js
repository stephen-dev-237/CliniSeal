import {DatabaseSync} from 'node:sqlite'
import {join} from 'node:path'
import {randomBytes,scrypt,timingSafeEqual} from 'node:crypto'
import {promisify} from 'node:util'

const derive=promisify(scrypt)
const random=()=>randomBytes(32).toString('hex')
export function accounts(directory,keys) {
  const db=new DatabaseSync(join(directory,'accounts.sqlite'))
  db.exec('CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, salt TEXT, digest BLOB, role TEXT NOT NULL)')
  const sessions=new Map()
  const pending=new Map()
  const attempts=new Map()
  function session(role) {
    const token=random()
    sessions.set(token,{role,until:Date.now()+8*3600000})
    return token
  }
  function identify(token) {
    const entry=sessions.get(token)
    if(entry?.until>Date.now()) return entry.role
    return Object.keys(keys).find(role=>keys[role]===token)
  }
  const insert=db.prepare('INSERT INTO users VALUES(?,?,?,?)')
  const lookup=db.prepare('SELECT * FROM users WHERE name=?')
  // Restore the configured demo account on hosts with ephemeral disks.
  const credential=process.env.CLINISEAL_DEMO_SCRYPT
  if(credential) {
    if(!/^[a-f0-9]{64}:[a-f0-9]{128}$/.test(credential)) throw Error('Invalid demo configuration')
    const [salt,digest]=credential.split(':')
    const existing=lookup.get('demo')
    if(!existing) insert.run('demo',salt,Buffer.from(digest,'hex'),'demo')
    else if(existing.role==='demo') {
      db.prepare("UPDATE users SET salt=?,digest=? WHERE name='demo'").run(salt,Buffer.from(digest,'hex'))
    } else throw Error('Demo username in use')
    console.log('Demo account ready')
  }
  async function handle(req,res,origin) {
    const url=new URL(req.url,origin)
    const send=(status,message)=>res.writeHead(status,{'Content-Type':'application/json'}).end(JSON.stringify(message))
    const redirect=location=>res.writeHead(303,{Location:location}).end()
    const {GOOGLE_CLIENT_ID:client_id,GOOGLE_CLIENT_SECRET:client_secret}=process.env
    const redirect_uri=origin+'/auth/callback'
    const now=Date.now()
    for(const map of [sessions,pending,attempts]) for(const [id,row] of map) if(row.until<now) map.delete(id)
    try {
      if(url.pathname==='/auth/callback') {
        const state=url.searchParams.get('state')
        const flow=pending.get(state)
        pending.delete(state)
        if(!flow || !req.headers.cookie?.split('; ').includes('csrf='+state)) throw Error()
        const tokens=await fetch('https://oauth2.googleapis.com/token',{method:'POST',body:new URLSearchParams({
          client_id,client_secret,redirect_uri,code:url.searchParams.get('code'),grant_type:'authorization_code'
        })}).then(r=>r.json())
        if(!tokens.access_token) throw Error()
        const profile=await fetch('https://openidconnect.googleapis.com/v1/userinfo',{
          headers:{authorization:'Bearer '+tokens.access_token}
        }).then(r=>r.json())
        if(!profile.sub || profile.email_verified!==true) throw Error()
        const name='google:'+profile.sub
        if(!lookup.get(name) && flow.role) insert.run(name,null,null,flow.role)
        const user=lookup.get(name)
        if(!user) return redirect('/#invite-required')
        return redirect('/#session='+session(user.role))
      }
      if(req.method!=='POST' || req.headers['content-type']!=='application/json') return send(400,{error:'Invalid request'})
      const chunks=[]
      let size=0
      for await(const chunk of req){
        size+=chunk.length
        if(size>4096) throw Error()
        chunks.push(chunk)
      }
      const body=JSON.parse(Buffer.concat(chunks).toString())
      const role=Object.keys(keys).find(k=>keys[k]===body.invite)
      if(url.pathname==='/auth/logout'){
        sessions.delete(req.headers.authorization?.slice(7))
        return send(200,{})
      }
      if(url.pathname==='/auth/google'){
        if(!client_id || !client_secret) return send(503,{error:'Google sign-in needs OAuth setup. Use your username or invitation link.'})
        const state=random()
        pending.set(state,{role,until:now+300000})
        res.setHeader('Set-Cookie','csrf='+state+'; HttpOnly; SameSite=Lax; Path=/auth; Max-Age=300'+(origin.startsWith('https:')?'; Secure':''))
        return send(200,{location:'https://accounts.google.com/o/oauth2/v2/auth?'+new URLSearchParams({
          client_id,redirect_uri,response_type:'code',scope:'openid email',state
        })})
      }
      if(url.pathname==='/auth/invite' && role) return send(200,{token:session(role)})
      const name=body.username.trim().toLowerCase()
      if(!/^[a-z0-9._-]{3,32}$/.test(name) || typeof body.password!=='string' || body.password.length>128)
        return send(400,{error:'Use 3-32 letters, digits, dots, underscores or hyphens for your username.'})
      const limit=attempts.get(name)||{count:0,until:now+60000}
      attempts.set(name,limit)
      if(++limit.count>10) return send(429,{error:'Try again in a minute.'})
      if(url.pathname==='/auth/register'){
        if(!role) return send(403,{error:'Open your role invitation to create an account.'})
        if(body.password.length<12) return send(400,{error:'Use at least 12 characters.'})
        const salt=random()
        const digest=await derive(body.password,salt,64)
        if(lookup.get(name)) return send(409,{error:'Username already taken.'})
        insert.run(name,salt,digest,role)
        return send(201,{token:session(role)})
      }
      const user=lookup.get(name)
      const digest=await derive(body.password,user?.salt||random(),64)
      if(!user || !timingSafeEqual(user.digest,digest)) return send(401,{error:'Incorrect username or password.'})
      return send(200,{token:session(user.role)})
    } catch {
      if(url.pathname==='/auth/callback') return redirect('/#google-error')
      return send(400,{error:'Sign-in failed. Check your details.'})
    }
  }
  return {identify,handle,close:()=>db.close()}
}
