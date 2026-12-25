// The address names a page and nothing else, and cannot open one a role may not see.
import assert from "node:assert/strict";
import {test} from "node:test";
import {build} from "esbuild";
import {mkdtempSync,rmSync} from "node:fs";
import {dirname,join} from "node:path";
import {fileURLToPath,pathToFileURL} from "node:url";
const root=dirname(dirname(fileURLToPath(import.meta.url)));
const scratch=mkdtempSync(join(root,"node_modules",".drlink-address-"));
let subject;
try{
 const path=join(scratch,"subject.mjs");
 await build({entryPoints:[join(root,"src","uxb-navigation.ts")],outfile:path,platform:"node",format:"esm",
  bundle:true,jsx:"automatic",external:["react","react-dom","react/jsx-runtime"],logLevel:"silent"});
 subject=await import(pathToFileURL(path).href);
}finally{rmSync(scratch,{recursive:true,force:true})}

test("a known page this role may see opens",()=>{
 for(const id of ["overview","hosts","policies","audit","setup","doctor"])
  assert.equal(subject.routeFromHash("#/"+id,"Read Only"),id);
 assert.equal(subject.routeFromHash("#/users","Admin"),"users");
});
test("a page outside the role falls back to the starting page",()=>{
 for(const id of ["users","integrations","enrollments"])for(const role of ["Operator","Read Only"])
  assert.equal(subject.routeFromHash("#/"+id,role),"");
 assert.equal(subject.routeFromHash("#/drafts","Read Only"),"");
});
test("anything else is not a page",()=>{
 for(const hash of ["","#","#/","#drlink-main-content","#/nope","#/hosts?x=1","#/hosts/","#/__proto__","#/constructor","/hosts"])
  assert.equal(subject.routeFromHash(hash,"Admin"),"",hash);
});
