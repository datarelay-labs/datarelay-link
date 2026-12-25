// AI accounts: only verified Core rows are shown, a sign-in never gets an
// account by default, and nothing secret or client-made is trusted.
import assert from "node:assert/strict";
import {test} from "node:test";
import {build} from "esbuild";
import {mkdtempSync,rmSync,readFileSync} from "node:fs";
import {dirname,join} from "node:path";
import {fileURLToPath,pathToFileURL} from "node:url";
const root=dirname(dirname(fileURLToPath(import.meta.url)));
const scratch=mkdtempSync(join(root,"node_modules",".drlink-ai-accounts-"));
let view,panel,nav;
try{
 for(const [name,file] of [["view","uxb-ai-accounts.ts"],["panel","p0-ai-accounts.tsx"],["nav","uxb-navigation.ts"]]){
  const outfile=join(scratch,name+".mjs");
  await build({entryPoints:[join(root,"src",file)],outfile,platform:"node",format:"esm",bundle:true,
   jsx:"automatic",external:["react","react-dom","react/jsx-runtime"],logLevel:"silent"});
  const module=await import(pathToFileURL(outfile).href);
  if(name==="view")view=module;else if(name==="panel")panel=module;else nav=module;
 }
}finally{rmSync(scratch,{recursive:true,force:true})}
const {createElement}=await import("react");
const {renderToStaticMarkup}=await import("react-dom/server");
const account={id:"aipr_0123456789abcdef",name:"alice",description:"Support",kind:"mcp-account",state:"ready",
 auth_mode:"oauth",last_authenticated_at:"2026-12-24T00:00:00Z",expires_at:null,command_timeout_seconds:60,
 connections:1,rules:[{name:"alice-look",enabled:true}],credential_hash:"HIDDEN"};
const connection={id:"aic_0123456789abcdef",identity:"alice",client_name:"Claude",redirect_host:"claude.ai",
 state:"connected",approved_by:"web:admin",created_at:"2026-12-24T00:00:00Z",last_used_at:null,token:"HIDDEN"};
const request={id:"oap_0123456789abcdef",client_name:"Chat\u202eGPT",redirect_host:"chatgpt.com",source_ip:"198.51.100.7",
 identity:null,expires_at:"2026-12-24T00:10:00Z",completion_token:"HIDDEN"};
const payload=(more={})=>({accounts:[account],connections:[connection],requests:[request],endpoint:"https://mcp.example.com/mcp",...more});

test("verified rows keep public fields only",()=>{
 const seen=view.observedAiAccounts(payload());
 assert.equal(seen.accounts[0].name,"alice");
 assert.equal(seen.connections[0].lastUsed,"Never");
 assert.equal(seen.requests[0].identity,null);
 assert.equal(seen.requests[0].client,"Chat GPT");
 assert.doesNotMatch(JSON.stringify(seen),/HIDDEN|token|hash/);
});
test("one bad row refuses the page instead of hiding access",()=>{
 for(const [key,row,changes] of [
   ["accounts",account,[{id:"alice"},{name:""},{state:"root"},{rules:null},{rules:[{name:"x"}]},{connections:-1},{connections:"1"}]],
   ["connections",connection,[{id:"x"},{identity:null},{state:"alive"}]],
   ["requests",request,[{id:null},{identity:7},{identity:undefined}]]])
  for(const change of changes)
   assert.equal(view.observedAiAccounts(payload({[key]:[{...row,...change}]})),null,JSON.stringify(change));
 for(const bad of [null,[],{},payload({accounts:{}}),payload({accounts:[account,account]})])
  assert.equal(view.observedAiAccounts(bad),null);
});
test("access is described from rules, never assumed",()=>{
 const row=change=>view.observedAiAccounts(payload({accounts:[{...account,...change}]})).accounts[0];
 assert.equal(view.accessLabel(row({})),"alice-look");
 assert.match(view.accessLabel(row({rules:[]})),/No rule names it · every request is denied/);
 assert.match(view.accessLabel(row({rules:[{name:"a",enabled:false}]})),/disabled · every request is denied/);
 assert.doesNotMatch(view.accessLabel(row({rules:[],kind:"identity"})),/denied/);
});
test("only accounts that may sign in can be approved",()=>{
 const rows=["ready","waiting for first sign-in","disabled","expired","revoked"].map((state,i)=>
  ({...account,id:"aipr_"+String(i).repeat(16),name:"u"+i,state}));
 const seen=view.observedAiAccounts(payload({accounts:rows})).accounts;
 assert.deepEqual(view.approvable(seen).map(row=>row.name),["u0","u1"]);
 const plain=view.observedAiAccounts(payload({accounts:rows.map(row=>({...row,kind:"identity"}))})).accounts;
 assert.deepEqual(view.approvable(plain).map(row=>row.name),["u0"]);
});
test("a last day is a real day that has not passed",()=>{
 const now=new Date(2026,11,24,12);
 assert.equal(new Date(view.endOfDay("2026-12-24",now)).getHours(),23);
 for(const bad of ["","2026-12-23","2026-02-30","2027-13-01","tomorrow"])assert.equal(view.endOfDay(bad,now),null,bad);
});
test("a change is done only when Core confirms that change",()=>{
 const ok={id:account.id,name:"alice",operation:"update",revision:4};
 assert.equal(view.observedAiReceipt(ok,{id:account.id,operation:"update"}),4);
 for(const bad of [null,{...ok,id:"other"},{...ok,operation:"create"},{...ok,revision:0},{...ok,revision:"4"}])
  assert.equal(view.observedAiReceipt(bad,{id:account.id,operation:"update"}),null);
 assert.equal(view.observedDecision({request_id:"r",status:"approved"},"r","approved"),true);
 assert.equal(view.observedDecision({request_id:"r",status:"denied"},"r","approved"),false);
 assert.equal(view.observedDecision({request_id:"x",status:"approved"},"r","approved"),false);
});
test("the page is for Admins and starts without claiming an empty list",()=>{
 assert.equal(nav.visibleRoute("ai-accounts","Admin"),true);
 for(const role of ["Operator","Read Only"])assert.equal(nav.visibleRoute("ai-accounts",role),false);
 assert.equal(nav.routeFromHash("#/ai-accounts","Operator"),"");
 const html=renderToStaticMarkup(createElement(panel.AiAccountsPanel,{api:async()=>payload(),onNavigate(){}}));
 assert.match(html,/Loading AI accounts/);
 assert.doesNotMatch(html,/No client has signed in|no accounts yet/);
});
test("a request has no preselected account",()=>{
 const source=readFileSync(join(root,"src","p0-ai-accounts.tsx"),"utf8");
 assert.match(source,/const value=chosen\[row\.id\]\|\|"";/);
 assert.match(source,/disabled=\{busy\|\|!value\} onClick=\{\(\)=>approve\(row\)\}/);
});
