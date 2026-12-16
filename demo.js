import {start,save} from './system.js'
import {mkdtempSync,rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
const directory=mkdtempSync(join(tmpdir(),'cliniseal-'))
const {run,close}=await start(directory)
try {
  await run('issue')
  for(const mode of ['exact','range']) {
    const {body:{id}}=await run('request',{mode})
    await run('grant',{id})
    const preview=await run('preview',{id})
    await run('release',preview)
    console.log(mode,await run('verify',{id}))
    save(await run('export',{id}),join('exports',mode))
  }
  await run('correct',{revision:1,id:'obs-0',value:'151'})
  await run('flush')
  console.table((await run('state')).payer.receipts)
  console.log('Witnessed events:',(await run('audit')).events.length)
} finally {
  await close()
  rmSync(directory,{recursive:true,force:true,maxRetries:10,retryDelay:150})
}
