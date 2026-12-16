const $=id=>document.getElementById(id)
const fragment=location.hash.slice(1)
if(fragment.startsWith('session=')){
  sessionStorage.keyToken=fragment.slice(8)
  history.replaceState(null,'','/')
}else if(['google-error','invite-required'].includes(fragment)){
  $('error').textContent='Google sign-in failed. First-time users need a role invitation.'
  history.replaceState(null,'','/')
}else if(location.hash) {
  $('quick').hidden=false
  $('token').value=location.hash.slice(1);sessionStorage.removeItem('keyToken')
  history.replaceState(null,'','/')
}
let state,preview,busy=false
const release=document.querySelector('[data-action=release]')
async function api(action,data={}) {
  const response=await fetch('/api/'+action,{method:'POST',headers:{authorization:'Bearer '+sessionStorage.keyToken},
    body:JSON.stringify({...data,lab:$('lab').value})})
  if(response.status===401) {
    sessionStorage.removeItem('keyToken')
    $('workspace').hidden=true
    $('login').hidden=false
    $('error').textContent='Invalid or expired key. Use a link from the current terminal.'
    throw Error('Sign in again')
  }
  if(response.status===403) throw Error('Action unavailable for this role')
  const body=await response.json()
  if(!response.ok) throw Error(body.error)
  return body
}
function status(message,error=false) {
  $('status').textContent=message
  $('status').className=error?'error':''
}
function scope() {
  const item=state.payer?.requests.find(r=>r.body.id===$('request').value)
  $('scope').textContent=item?item.body.policy.fields.map(f=>f.code+' · '+f.unit).join(' / '):'No requests yet'
  preview=null
  release.disabled=true
}
async function refresh(selected=$('request').value) {
  state=await api('state')
  $('role').textContent=state.role==='demo'?'All roles · local demo':state.role
  document.querySelectorAll('[data-roles]').forEach(el=>el.hidden=state.role!=='demo'&&!el.dataset.roles.split(' ').includes(state.role))
  const {latest,rows}=state.lab
  $('report').textContent=latest?'Report · revision '+latest.revision:'Source report'
  document.querySelector('[data-action=issue]').hidden=!!latest
  $('edit').hidden=!latest
  $('observation').replaceChildren(...(rows||[]).map(r=>new Option(r.id+' · '+r.code+' · '+r.value/1000+' '+r.unit,r.id)))
  const requests=(state.payer?.requests||[]).filter(r=>r.body.policy.issuer===$('lab').value).reverse()
  $('request').replaceChildren(...requests.map(({body:r})=>new Option(r.id.slice(0,8)+' · '+r.policy.mode+' · revision '+r.policy.revision,r.id)))
  if(requests.some(r=>r.body.id===selected)) $('request').value=selected
  $('import').hidden=!!latest
  const receipts=state.payer?.receipts.filter(x=>requests.some(r=>r.body.id===x.id))||[]
  const stats=[['Report',latest?'Signed / r'+latest.revision:'Awaiting signature']]
  if(state.payer) stats.push(['Requests',requests.length],['Receipts',receipts.length],['Needs review',receipts.filter(x=>x.review).length])
  $('stats').replaceChildren(...stats.map(([label,value])=>{
    const cell=document.createElement('div')
    const number=document.createElement('b')
    number.textContent=value
    cell.append(label,number)
    return cell
  }))
  scope()
  $('receipts').replaceChildren()
  for(const item of state.payer?.receipts||[]) {
    if(!requests.some(r=>r.body.id===item.id)) continue
    const row=document.createElement('div')
    row.className='receipt'
    const label=document.createElement('b')
    label.textContent=item.id.slice(0,8)+' · '+item.mode+' · r'+item.revision+(item.review?' · Review required':'')
    if(item.review) label.className='warning'
    row.append(label)
    for(const [action,text] of [['verify','Verify'],['offline','Offline'],['export','Export JSON']]) {
      const button=document.createElement('button')
      button.textContent=text
      button.onclick=()=>act(action,item.id)
      row.append(button)
    }
    $('receipts').append(row)
  }
  if(!$('receipts').children.length) $('receipts').textContent='No receipts for this lab yet.'
}
async function act(action,id=$('request').value) {
  if(busy) return
  busy=true
  status('Working… Range proofs can take several seconds.')
  try {
    if(action==='refresh') {await refresh();status('Workspace updated');return}
    const data={id}
    if(action==='issue' && $('bundle').files.length) data.bundle=JSON.parse(await $('bundle').files[0].text())
    if(action==='revoke') data.id=$('keyId').value.trim()
    if(['rotate','revoke'].includes(action) && !confirm('Confirm '+action+' for the selected laboratory?')) return
    if(action==='request') {data.id=crypto.randomUUID();data.mode=$('mode').value}
    if(action==='correct') Object.assign(data,{id:$('observation').value,value:$('value').value,revision:state.lab.latest.revision})
    if(action==='release') data.digest=preview?.digest
    if(action==='offline') data.offline=true
    const result=await api(action==='offline'?'verify':action,data)
    if(action==='export') {
      const a=document.createElement('a')
      a.href=URL.createObjectURL(new Blob([JSON.stringify(result)],{type:'application/json'}))
      a.download='receipt-'+id+'.json'
      a.click()
      setTimeout(()=>URL.revokeObjectURL(a.href),2000)
    }
    $('outcome').textContent=action==='verify'||action==='offline'?'Authentic · '+result.currency:action==='audit'?'Witness verified':action==='preview'?'Hospital preview':'Transaction details'
    const summary=action==='audit'?{events:result.events.length,head:result.head,witness:result.witness}:action==='release'?{receipt:result.body.releaseId}:result
    const details=result.summary||result
    const messages={
      issue:'Report signed. An insurer can now request evidence.',
      grant:'One release authorized for 15 minutes.',withdraw:'Authorization withdrawn.',
      request:'Request sent. Patient authorization is required.',
      release:'Evidence released to the insurer.',correct:'Correction signed. Earlier receipts need review.',
      audit:result.events?.length+' events verified against the witness checkpoint.',
      trust:result.trust?.body.keys.length+' keys in the signed registry.',
      export:'Receipt downloaded.',rotate:'Key rotated. Previous ID copied to the retirement field.',revoke:'Retired key revoked.'
    }
    if(action==='rotate') $('keyId').value=result.previous
    $('summary').textContent=messages[action]||details.results?.map(r=>
      (r.code==='1558-6'?'Glucose':'HbA1c')+' / '+(r.satisfied?'Within 100-150 mg/dL. Value hidden.':r.value+' '+r.unit)).join('  |  ')
    $('result').textContent=JSON.stringify(summary,null,2)
    await refresh(action==='request'?result.body.id:id)
    if(action==='preview') {preview=result;release.disabled=false}
    status(action==='correct'?'Revision signed. Refresh the inbox after delivery.':'Completed '+action)
  } catch(error) {status(error.message,true)}
  finally {busy=false}
}
document.querySelectorAll('[data-action]').forEach(button=>button.onclick=()=>act(button.dataset.action))
$('request').onchange=scope
$('lab').onchange=$('refresh').onclick=()=>act('refresh')
function draw(canvas) {
  const {width,height}=canvas.getBoundingClientRect()
  if(!width||!height) return
  const ctx=canvas.getContext('2d')
  canvas.width=width*2
  canvas.height=height*2
  ctx.scale(2,2)
  const banner=canvas.id==='banner'
  ctx.translate(width*(banner ? .69 : .53),height*(banner ? .57 : .385))
  ctx.rotate(-.52)
  const radius=banner ? width*.21:Math.min(width*.5,height*.285)
  ctx.globalCompositeOperation='lighter'
  for(let i=0;i<235;i++){
    const t=i/234
    ctx.beginPath()
    for(let j=0;j<=400;j++){
      const a=j*Math.PI/200
      const r=radius*(.76+.23*Math.cos(a*3+t*4)+.12*Math.sin(a*2-t*3))
      const x=r*Math.cos(a)+radius*.34*Math.cos(t*4)
      const y=r*Math.sin(a)*.81+radius*.28*Math.sin(t*5+a)
      ctx.lineTo(x,y)
    }
    ctx.closePath()
    ctx.strokeStyle='hsla('+(151+t*22)+',85%,65%,.46)'
    ctx.lineWidth=.76
    ctx.stroke()
  }
}
// Paint the same curved bands at two scales behind each glass surface.
function background(){
  const canvas=$('backdrop')
  const width=innerWidth, height=innerHeight
  const dark=document.documentElement.dataset.theme==='dark'
  const ctx=canvas.getContext('2d')
  canvas.width=width
  canvas.height=height
  const field=document.createElement('canvas')
  field.width=width
  field.height=height
  const pen=field.getContext('2d')
  const unit=Math.max(540,Math.min(width,height*1.6))
  pen.fillStyle=dark?'#001e1a':'#90dac7'
  pen.fillRect(0,0,width,height)
  function band(x,y,angle,stretch,radius){
    pen.save()
    pen.translate(width*x,height*y)
    pen.rotate(angle)
    pen.scale(stretch,1)
    const size=unit*radius
    const shade=pen.createRadialGradient(0,0,0,0,0,size)
    const stops=dark?['#00120f00','#001912','#006854','#00c39a','#adffe7','#016b51','#00221c00']:
      ['#d4fff200','#d4fff2','#72d6bc','#008468','#caffef','#00ab84','#00624c00']
    ;[0,.52,.76,.87,.885,.91,1].forEach((p,i)=>shade.addColorStop(p,stops[i]))
    pen.fillStyle=shade
    pen.fillRect(-size,-size,size*2,size*2)
    pen.restore()
  }
  band(.2,.09,-.61,1.85,.49)
  band(.88,.81,-.8,1.94,.31)
  band(.28,1.18,-.42,1.65,.34)
  ctx.drawImage(field,0,0)
  const panels=document.querySelectorAll('form,section,#stats,#status,.intro')
  for(const panel of panels){
    const {x,y,width:w,height:h}=panel.getBoundingClientRect()
    if(!w||!h||y>height||y+h<0) continue
    const radius=parseFloat(getComputedStyle(panel).borderTopLeftRadius)
    for(const [inset,zoom] of [[0,1.26],[5,1.08]]){
      ctx.save()
      ctx.beginPath()
      ctx.roundRect(x+inset,y+inset,w-2*inset,h-2*inset,Math.max(0,radius-inset))
      ctx.clip()
      ctx.translate(x+w/2,y+h/2)
      ctx.scale(zoom,zoom)
      ctx.drawImage(field,-x-w/2,-y-h/2)
      ctx.restore()
    }
  }
}
let frame
function scheduleGlass(){
  cancelAnimationFrame(frame)
  frame=requestAnimationFrame(background)
}
const glassObserver=new ResizeObserver(scheduleGlass)
document.querySelectorAll('form,section,#stats,#status,.intro').forEach(panel=>glassObserver.observe(panel))
window.addEventListener('scroll',scheduleGlass,{passive:true})
function paint(){background();draw($('art'));draw($('banner'))}
window.addEventListener('resize',paint)
function theme(dark){
  document.documentElement.dataset.theme=dark?'dark':'light'
  $('theme').textContent=dark?'\u2600':'\u263e'
  localStorage.theme=document.documentElement.dataset.theme
  scheduleGlass()
}
theme(localStorage.theme==='dark')
$('theme').onclick=()=>theme(localStorage.theme!=='dark')
$('show').onclick=()=>{
  const visible=$('password').type==='password'
  $('password').type=visible?'text':'password'
  $('show').textContent=visible?'Hide':'Show'
}
$('logout').onclick=async()=>{
  try {await fetch('/auth/logout',{method:'POST',headers:{'Content-Type':'application/json',authorization:'Bearer '+sessionStorage.keyToken},body:'{}'})}
  finally{sessionStorage.removeItem('keyToken');location.reload()}
}
async function signIn(key){
  $('enter').disabled=true
  sessionStorage.keyToken=key
  try{
    await refresh()
    $('login').hidden=true
    $('workspace').hidden=false
    $('token').value=''
    $('summary').textContent='Select an action to see its result here.'
    status('Workspace updated')
    paint()
  }catch(error){
    sessionStorage.removeItem('keyToken')
    if(!$('error').textContent) $('error').textContent=error.message
  }finally{$('enter').disabled=false}
}
let registering=false
$('create').onclick=()=>{
  registering=!registering
  $('invitation').hidden=!registering
  $('title').textContent=registering?'Create account':'Welcome back'
  $('hint').textContent=registering?'Use your invitation and a password of 12+ characters.':'Sign in to your workspace.'
  $('password').autocomplete=registering?'new-password':'current-password'
  $('prompt').textContent=registering?'Already registered?':'New to CliniSeal?'
  $('create').textContent=registering?'Sign in':'Create one'
  $('enter').textContent=registering?'Create account':'Sign in'
  $('error').textContent=''
}
async function authenticate(action){
  $('error').textContent=''
  try{
    const response=await fetch('/auth/'+action,{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({username:$('username').value,password:action==='google'?'':$('password').value,
        invite:$('token').value.trim().split('#').at(-1)})})
    const result=await response.json()
    if(!response.ok) throw Error(result.error)
    if(result.location){location.assign(result.location);return}
    $('password').value=''
    await signIn(result.token)
  } catch(error){$('error').textContent=error.message}
}
$('quick').onclick=()=>authenticate('invite')
$('google').onclick=()=>authenticate('google')
$('auth').onsubmit=e=>{
  e.preventDefault()
  authenticate(registering?'register':'login')
}
paint()
if(sessionStorage.keyToken) signIn(sessionStorage.keyToken)
