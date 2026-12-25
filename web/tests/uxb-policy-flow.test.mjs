// A rule row says who reaches what. Missing or unsafe names are UNKNOWN, never guessed.
import assert from "node:assert/strict";
import {test} from "node:test";
import {build} from "esbuild";
import {mkdtempSync,rmSync} from "node:fs";
import {dirname,join} from "node:path";
import {fileURLToPath,pathToFileURL} from "node:url";
const root=dirname(dirname(fileURLToPath(import.meta.url)));
const scratch=mkdtempSync(join(root,"node_modules",".drlink-flow-"));
let subject;
try{
 const path=join(scratch,"subject.mjs");
 await build({entryPoints:[join(root,"src","uxb-policy-flow.tsx")],outfile:path,platform:"node",format:"esm",
  bundle:true,jsx:"automatic",external:["react","react-dom","react/jsx-runtime"],logLevel:"silent"});
 subject=await import(pathToFileURL(path).href);
}finally{rmSync(scratch,{recursive:true,force:true})}
const {createElement}=await import("react");
const {renderToStaticMarkup}=await import("react-dom/server");
const rule={plane:"remote",sources:["office"],destinations:["web-01"],services:["ssh-tcp"]};

test("rule flow uses the names Core returned for each plane",()=>{
 assert.deepEqual(subject.observedPolicyFlow(rule),{source:"office",destination:"web-01",selector:"ssh-tcp"});
 assert.deepEqual(subject.observedPolicyFlow({plane:"ai",sources:["bot"],destinations:["web-01"],permissions:["read"],services:["x"]}),
  {source:"bot",destination:"web-01",selector:"read"});
 assert.equal(subject.observedPolicyFlow({...rule,services:["a","b","c","d","e"]}).selector,"a, b, c +2 more");
});
test("missing, empty, nested or unsafe names stay UNKNOWN",()=>{
 for(const bad of [undefined,null,[],"office",[""],[{name:"x"}],["a\u202eb"],["a\nb"],["x".repeat(161)],["ok",7]])
  assert.equal(subject.observedPolicyFlow({...rule,sources:bad}).source,"UNKNOWN",JSON.stringify(bad));
 for(const row of [null,undefined,"x",[],{}])
  assert.deepEqual(subject.observedPolicyFlow(row),{source:"UNKNOWN",destination:"UNKNOWN",selector:"UNKNOWN"});
});
test("the cell reads as a sentence without the arrow",()=>{
 const html=renderToStaticMarkup(createElement(subject.PolicyFlowCell,{row:rule}));
 assert.match(html,/office.*aria-hidden="true">→.* to .*web-01.*ssh-tcp/);
});
