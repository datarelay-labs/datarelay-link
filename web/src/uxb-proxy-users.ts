/** Proxy Users: read-only projections of Core answers and form values.
 * Core owns every rule about accounts and passwords; this module only decides
 * what may be shown and what the form sends. */
import {isObservedAbsoluteTime} from "./uxb-integrations-state";

export type ProxySignIn="keep"|"users"|"none";
export type ProxyUser={id:string,name:string,description:string,
  status:"active"|"disabled"|"revoked"|"invalid",
  passwordChanged:string,rules:{name:string,enabled:boolean}[]};
export type ProxyEndpoint={address:string,state:"listening"|"off"|"error"|"unknown",error:string};

const ID=/^pxu_[0-9a-f]{16}$/;
const NAME=/^[A-Za-z][A-Za-z0-9._-]{0,63}$/;
const BANNED=/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g;
const STATUSES=new Set(["active","disabled","revoked","invalid"]);
export const PASSWORD_MIN=12;

function text(value:unknown,max:number):string{
 return typeof value==="string"?value.replace(BANNED," ").trim().slice(0,max):"";
}

/** Names typed in a rule form, or null when any of them cannot be a user name. */
export function parseProxyUserNames(input:string):string[]|null{
 const names=input.split(",").map(item=>item.trim()).filter(Boolean);
 if(!names.length||names.length>100||names.some(name=>!NAME.test(name)))return null;
 const seen=new Set<string>();
 return names.filter(name=>{
   const key=name.toLowerCase();
   if(seen.has(key))return false;
   seen.add(key);return true;
 });
}

/** Value of `proxy_users` in a rule change. `undefined` keeps the current
 * requirement, so an unrelated edit can never remove it. */
export function proxyUsersForRule(mode:string,choice:ProxySignIn,input:string):string[]|"none"|null|undefined{
 if(mode!=="whitelist"||choice==="keep")return undefined;
 return choice==="none"?"none":parseProxyUserNames(input);
}

/** What one Internet Access rule asks at the proxy. */
export function ruleSignInLabel(rule:unknown):string{
 const row=(rule&&typeof rule==="object"?rule:{}) as Record<string,unknown>;
 if(row.plane!=="internet")return "Not applicable";
 if(row.proxy_auth_required===false)return "No password";
 if(row.proxy_auth_required!==true)return "UNKNOWN";
 const names=Array.isArray(row.proxy_users)
   ?row.proxy_users.filter((name):name is string=>typeof name==="string"&&NAME.test(name)):[];
 if(!names.length)return "Password required · no user named (nobody passes)";
 return "Password required · "+names.slice(0,3).join(", ")
   +(names.length>3?" +"+(names.length-3):"");
}

/** Refuse the whole list when any row is not what Core documents: a partial
 * account list would hide a user who can still sign in. */
export function observedProxyUsers(payload:unknown):{users:ProxyUser[],endpoint:ProxyEndpoint}|null{
 if(!payload||typeof payload!=="object"||Array.isArray(payload))return null;
 const {items,endpoint}=payload as Record<string,unknown>;
 if(!Array.isArray(items))return null;
 const ids=new Set<string>(),users:ProxyUser[]=[];
 for(const raw of items){
   if(!raw||typeof raw!=="object"||Array.isArray(raw))return null;
   const row=raw as Record<string,unknown>;
   if(typeof row.id!=="string"||!ID.test(row.id)||ids.has(row.id)
     ||typeof row.name!=="string"||!NAME.test(row.name)
     ||typeof row.status!=="string"||!STATUSES.has(row.status)
     ||!Array.isArray(row.rules))return null;
   const rules=[];
   for(const item of row.rules){
     const rule=(item&&typeof item==="object"?item:{}) as Record<string,unknown>;
     if(typeof rule.name!=="string"||typeof rule.enabled!=="boolean")return null;
     rules.push({name:text(rule.name,128),enabled:rule.enabled});
   }
   ids.add(row.id);
   users.push({id:row.id,name:row.name,description:text(row.description,256),
     status:row.status as ProxyUser["status"],
     passwordChanged:isObservedAbsoluteTime(row.password_changed_at)
       ?row.password_changed_at as string:"UNKNOWN",rules});
 }
 const port=(endpoint&&typeof endpoint==="object"?endpoint:{}) as Record<string,unknown>;
 const state=["listening","off","error"].includes(String(port.state))
   ?port.state as ProxyEndpoint["state"]:"unknown";
 return {users,endpoint:{address:text(port.address,300),state,error:text(port.error,300)}};
}

export function endpointSummary(endpoint:ProxyEndpoint):string{
 if(endpoint.state==="listening")return "Open. Clients use this address as their HTTPS proxy.";
 if(endpoint.state==="off")return "Closed, because no enabled rule requires a Proxy User.";
 if(endpoint.state==="error")return "Not working: "+(endpoint.error||"see the drlink-egress log")
   +". Rules that require a password deny everyone until this is fixed.";
 return "UNKNOWN. The proxy service has not reported its state.";
}

export function statusLabel(status:ProxyUser["status"]):string{
 return {active:"Active",disabled:"Disabled",revoked:"Revoked",
   invalid:"Password unusable · set a new one"}[status];
}

/** Why a new password cannot be sent yet, or "" when it can. */
export function passwordProblem(password:string,repeat:string):string{
 if(!password)return "";
 if(password.length<PASSWORD_MIN)return "Use at least "+PASSWORD_MIN+" characters.";
 if(/[\u0000-\u001f\u007f]/.test(password))return "Control characters are not allowed.";
 if(password!==repeat)return repeat?"The two passwords are different.":"Repeat the password.";
 return "";
}

/** A change counts as done only when Core names the same user and operation. */
export function observedProxyUserReceipt(result:unknown,expected:{id?:string,name?:string,operation:string}):number|null{
 if(!result||typeof result!=="object"||Array.isArray(result))return null;
 const row=result as Record<string,unknown>;
 if(typeof row.id!=="string"||!ID.test(row.id))return null;
 if(expected.id!==undefined&&row.id!==expected.id)return null;
 if(expected.name!==undefined&&row.name!==expected.name)return null;
 if(row.operation!==expected.operation)return null;
 return typeof row.revision==="number"&&Number.isInteger(row.revision)&&row.revision>0?row.revision:null;
}
