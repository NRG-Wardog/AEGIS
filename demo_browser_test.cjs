const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const {pathToFileURL}=require('node:url');
(async()=>{
 const browser=await chromium.launch({headless:true});
 try{
  const page=await browser.newPage({viewport:{width:1280,height:900}});
  const errors=[];page.on('pageerror',e=>errors.push(e.message));
  await page.goto(pathToFileURL(require('node:path').resolve('demo.html')).href);
  const n=await page.locator('#rows tr').count();assert(n>0);
  await page.locator('#search').fill('no-such-scenario-123');assert.equal(await page.locator('#rows tr').count(),0);
  await page.locator('#search').fill('');assert.equal(await page.locator('#rows tr').count(),n);
  await page.locator('#filter').selectOption('deny');const denied=await page.locator('#rows tr').count();assert(denied>0 && denied<n);
  await page.locator('#filter').selectOption('allow');const allowed=await page.locator('#rows tr').count();assert(allowed>0 && allowed<n);
  await page.locator('#filter').selectOption('all');
  if(await page.locator('#matrix').count()){
   // UI-only fixture, never exported as security evidence. Check invalid input rejection.
   await page.locator('#matrix').setInputFiles({name:'invalid.json',mimeType:'application/json',buffer:Buffer.from('{}')});
   await page.waitForFunction(()=>document.getElementById('matrixStatus').textContent.startsWith('Unable to load:'));
   assert(await page.locator('#toggles').isDisabled());
  }
  assert.deepEqual(errors,[]);
  await page.screenshot({path:'demo-browser.png',fullPage:true});
  await page.setViewportSize({width:390,height:844});
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth));
  await page.screenshot({path:'demo-browser-mobile.png',fullPage:true});
  fs.writeFileSync('demo-browser-evidence.json',JSON.stringify({scope:'headless browser interaction and responsive layout',recorded_rows:n,denied,allowed,page_errors:errors,invalid_matrix_rejected:await page.locator('#matrix').count()>0},null,2));
  console.log('Browser acceptance passed:',n,'recorded rows');
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exit(1)});
