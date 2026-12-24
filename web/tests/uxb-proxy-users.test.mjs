// Proxy Users: only verified Core rows are shown, a rule edit never drops the
// password requirement by accident, and no password is rendered.
import assert from "node:assert/strict";
import {test} from "node:test";
import {build} from "esbuild";
import {mkdtempSync,rmSync,readFileSync} from "node:fs";
import {dirname,join} from "node:path";
import {fileURLToPath,pathToFileURL} from "node:url";
const root=dirname(dirname(fileURLToPath(import.meta.url)));
const scratch=mkdtempSync(join(root,"node_modules",".drlink-proxy-users-"));
let view,panel,flow;
try{
 for(const [name,file] of [["view","uxb-proxy-users.ts"],["panel","p0-proxy-users.tsx"],["flow","uxb-policy-flow.tsx"]]){
  const outfile=join(scratch,name+".mjs");
  await build({entryPoints:[join(root,"src",file)],outfile,platform:"node",format:"esm",bundle:true,
   jsx:"automatic",external:["react","react-dom","react/jsx-runtime"],logLevel:"silent"});
  const module=await import(pathToFileURL(outfile).href);
  if(name==="view")view=module;else if(name==="panel")panel=module;else flow=module;
 }
}finally{rmSync(scratch,{recursive:true,force:true})}
const {createElement}=await import("react");
const {renderToStaticMarkup}=await import("react-dom/server");
const user={id:"pxu_0123456789abcdef",name:"alice",description:"CI",status:"active",
 password_changed_at:"2026-12-24T00:00:00Z",rules:[{name:"allow",enabled:true}],password_verifier:"HIDDEN"};
const payload=(items,endpoint={address:"https://relay:6104",state:"listening",error:""})=>({items,endpoint});

test("a verified list keeps public fields only",()=>{
 const observed=view.observedProxyUsers(payload([user]));
 assert.deepEqual(observed.users,[{id:user.id,name:"alice",description:"CI",status:"active",
  passwordChanged:"2026-12-24T00:00:00Z",rules:[{name:"allow",enabled:true}]}]);
 assert.doesNotMatch(JSON.stringify(observed),/HIDDEN|verifier/);
 assert.deepEqual(view.observedProxyUsers(payload([])).users,[]);
});
test("one bad row refuses the list instead of hiding an account",()=>{
 for(const bad of [{id:"alice"},{id:7},{name:"a b"},{name:null},{status:"root"},{status:undefined},
   {rules:null},{rules:[{name:"x"}]},{rules:[null]}])
  assert.equal(view.observedProxyUsers(payload([{...user,...bad}])),null,JSON.stringify(bad));
 for(const bad of [null,[],"x",{},{items:{}},payload([null]),payload([user,user])])
  assert.equal(view.observedProxyUsers(bad),null);
});
test("port state is never better than what Core reported",()=>{
 for(const bad of [null,undefined,{},{state:"open"},{state:{}}])
  assert.equal(view.observedProxyUsers({items:[],endpoint:bad}).endpoint.state,"unknown");
 assert.match(view.endpointSummary({address:"",state:"error",error:"no certificate"}),/no certificate.*deny everyone/);
 assert.match(view.endpointSummary({address:"",state:"unknown",error:""}),/^UNKNOWN/);
});
test("a rule edit sends users only when the operator chose to change them",()=>{
 assert.equal(view.proxyUsersForRule("whitelist","keep","alice"),undefined);
 assert.equal(view.proxyUsersForRule("blacklist","none",""),undefined);
 assert.equal(view.proxyUsersForRule("whitelist","none",""),"none");
 assert.deepEqual(view.proxyUsersForRule("whitelist","users"," alice, bob ,ALICE"),["alice","bob"]);
 for(const bad of [""," , ","a b","alice;bob","1x"])
  assert.equal(view.proxyUsersForRule("whitelist","users",bad),null,bad);
});
test("rule rows say who must sign in, and UNKNOWN when Core did not say",()=>{
 const rule={plane:"internet",proxy_auth_required:true,proxy_users:["alice"]};
 assert.equal(view.ruleSignInLabel(rule),"Password required · alice");
 assert.match(view.ruleSignInLabel({...rule,proxy_users:[]}),/nobody passes/);
 assert.equal(view.ruleSignInLabel({...rule,proxy_auth_required:false}),"No password");
 assert.equal(view.ruleSignInLabel({plane:"internet"}),"UNKNOWN");
 assert.equal(view.ruleSignInLabel({plane:"remote"}),"Not applicable");
 const cell=row=>renderToStaticMarkup(createElement(flow.PolicyFlowCell,{row:{sources:["a"],destinations:["b"],services:["c"],...row}}));
 assert.match(cell(rule),/Password required · alice/);
 assert.doesNotMatch(cell({plane:"remote"}),/Password|Not applicable/);
});
test("password checks explain the problem and never repeat the password",()=>{
 assert.equal(view.passwordProblem("",""),"");
 assert.match(view.passwordProblem("short","short"),/at least 12/);
 assert.match(view.passwordProblem("long enough pw",""),/Repeat/);
 assert.match(view.passwordProblem("long enough pw","long enough px"),/different/);
 assert.equal(view.passwordProblem("long enough pw","long enough pw"),"");
});
test("a change is confirmed only for the same user and operation",()=>{
 const good={id:user.id,name:"alice",operation:"create",revision:4};
 assert.equal(view.observedProxyUserReceipt(good,{name:"alice",operation:"create"}),4);
 for(const bad of [{...good,name:"bob"},{...good,operation:"delete"},{...good,revision:"4"},{...good,revision:0},{...good,id:"x"},null,[]])
  assert.equal(view.observedProxyUserReceipt(bad,{name:"alice",operation:"create"}),null);
 assert.equal(view.observedProxyUserReceipt(good,{id:"pxu_ffffffffffffffff",operation:"create"}),null);
});
test("the page starts as loading, not as an empty list",()=>{
 const html=renderToStaticMarkup(createElement(panel.ProxyUsersPanel,{api:async()=>({}),onNavigate(){}}));
 assert.match(html,/Loading Proxy Users/);
 assert.doesNotMatch(html,/There are no Proxy Users/);
});
test("password inputs are masked and cleared after every attempt",()=>{
 const source=readFileSync(join(root,"src","p0-proxy-users.tsx"),"utf8");
 assert.equal((source.match(/type="password" autoComplete="new-password"/g)||[]).length,2);
 assert.match(source,/finally\{\s*setPassword\(""\);setRepeat\(""\);/);
 assert.doesNotMatch(source,/localStorage|sessionStorage|console\./);
});
