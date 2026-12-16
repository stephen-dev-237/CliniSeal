import {rm} from 'node:fs/promises'
import {serve} from './server.js'
import {spawn} from 'node:child_process'
import {resolve} from 'node:path'
import {tmpdir} from 'node:os'
import {readFileSync,writeFileSync,mkdtempSync,existsSync} from 'node:fs'
import {setTimeout as sleep} from 'node:timers/promises'
import assert from 'node:assert/strict'
const data=mkdtempSync(resolve(tmpdir(),'cliniseal-data-'))
const app=await serve(data)
const executable=process.env.EDGE_PATH || 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe'
if (!existsSync(executable)) { await app.close(); throw Error('Set EDGE_PATH to the Edge executable.') }
const profile=mkdtempSync(resolve(data,'cliniseal-browser-'))
const edge=spawn(executable,['--headless','--hide-scrollbars','--disable-gpu','--no-first-run','--user-data-dir='+profile,'--remote-debugging-port=0','about:blank'],{windowsHide:true,stdio:'ignore'})
let ws
try {
let port
for(let i=0;i<50&&!port;i++) {
 await sleep(100)
 try{port=parseInt(readFileSync(profile+'/DevToolsActivePort','utf8'))}catch{}
}
const list=await (await fetch('http://127.0.0.1:'+port+'/json/list')).json()
ws=new WebSocket(list.find(t=>t.type==='page').webSocketDebuggerUrl)
await new Promise(r=>ws.onopen=r)
let n=0,pending={}
ws.onmessage=m=>{
 const {id,result,error,method,params}=JSON.parse(m.data)
 if(id)pending[id]?.(error||result)
 if(method==='Runtime.exceptionThrown') console.log(params.exceptionDetails.exception.description.split('at http')[0])
}
const call=(method,params={})=>new Promise(r=>{pending[++n]=r;ws.send(JSON.stringify({method,params,id:n}))})
await call('Runtime.enable')
const js=async expression=>(await call('Runtime.evaluate',{expression,returnByValue:true})).result?.value
const size=(width,height)=>call('Emulation.setDeviceMetricsOverride',{width,height,deviceScaleFactor:1,mobile:false})
async function waitFor(text) {
  for(let i=0;i<300;i++) {
    await sleep(120)
    const status=await js("document.getElementById('status')?.textContent")
    if(status?.includes(text)) return
    if(await js("document.getElementById('status')?.classList.contains('error')")) throw Error(status)
  }
  throw Error('Timed out waiting for '+text)
}
await call('Page.navigate',{url:app.base+'/#'+app.keys.demo})
await sleep(900)
await size(1280,800)
await sleep(350)
async function screenshot(name){
 if(!process.env.CLINISEAL_SHOTS) return
 const shot=await call('Page.captureScreenshot',{format:'png'})
 writeFileSync(process.env.CLINISEAL_SHOTS+'/'+name+'.png',Buffer.from(shot.data,'base64'))
}
await screenshot('Signin')
await js("document.getElementById('create').click();document.getElementById('username').value='sample';document.getElementById('password').value='temporary-test-pass';document.getElementById('enter').click()")
await waitFor('updated')
await screenshot('Dashboard')
for(const action of ['issue','request','grant','preview','release']) {
  await js("document.querySelector('[data-action="+action+"]').click()")
  await waitFor('Completed '+action)
}
await js("document.querySelector('#receipts button').click()")
await waitFor('Completed verify')
assert.ok(await js("document.getElementById('summary').innerText.includes('Value hidden')"))
for(const width of [360,768,1280]) {
  await size(width,850)
  assert.ok(await js('document.documentElement.scrollWidth <= innerWidth'))
}
await js("document.getElementById('theme').click()")
assert.equal(await js("document.documentElement.dataset.theme"),'dark')
await screenshot('Dark')
await js("document.getElementById('logout').click()")
await sleep(800)
assert.ok(await js("!document.getElementById('login').hidden && !sessionStorage.keyToken"))
await js("document.getElementById('username').value='sample';document.getElementById('password').value='wrong';document.getElementById('enter').click()")
await sleep(400)
assert.ok(await js("document.getElementById('error').textContent.includes('Incorrect')"))
await js("document.getElementById('password').value='temporary-test-pass';document.getElementById('enter').click()")
await waitFor('updated')
console.log('Browser workflow passed at 360, 768, 1280')
} finally {
  if(ws?.readyState===1) ws.send(JSON.stringify({id:999999,method:'Browser.close'}))
  for(let i=0;i<50 && edge.exitCode===null;i++) await sleep(100)
  if(edge.exitCode===null) edge.kill()
  ws?.close()
  await app.close()
  await sleep(700)
  await rm(data,{recursive:true,force:true,maxRetries:12,retryDelay:300})
}


