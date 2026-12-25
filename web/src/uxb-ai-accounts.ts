/** AI accounts: read-only projections of Core answers. Core decides who may sign
 * in and what they may do; this module only decides what may be shown. */
import {isObservedAbsoluteTime} from "./uxb-integrations-state";

export type AiAccount={id:string,name:string,description:string,mcp:boolean,state:string,ready:boolean,
  enabled:boolean,lastSignIn:string,expires:string,commandTimeout:number|null,connections:number,
  rules:{name:string,enabled:boolean}[]};
export type AiConnection={id:string,identity:string,client:string,host:string,state:string,
  approvedBy:string,created:string,lastUsed:string};
export type AiRequest={id:string,client:string,host:string,source:string,identity:string|null,expires:string};
export type AiView={accounts:AiAccount[],connections:AiConnection[],requests:AiRequest[],endpoint:string};

const NAME=/^[^\u0000-\u001f\u007f]{1,128}$/;
const BANNED=/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g;
const STATES=new Set(["ready","waiting for first sign-in","disabled","expired","revoked"]);
const CONNECTION_STATES=new Set(["connected","sign-in expired","identity disabled","identity expired","closed"]);

function text(value:unknown,max:number):string{
 return typeof value==="string"?value.replace(BANNED," ").trim().slice(0,max):"";
}
function when(value:unknown,none:string):string{
 if(value===null||value===undefined||value==="")return none;
 return isObservedAbsoluteTime(value)?value:"UNKNOWN";
}
function rowOf(raw:unknown):Record<string,unknown>|null{
 return raw&&typeof raw==="object"&&!Array.isArray(raw)?raw as Record<string,unknown>:null;
}

/** Refuse everything when any row is not what Core documents: a partial list
 * would hide an account or client that still has access. */
export function observedAiAccounts(payload:unknown):AiView|null{
 const top=rowOf(payload);
 if(!top||!Array.isArray(top.accounts)||!Array.isArray(top.connections)||!Array.isArray(top.requests))return null;
 const accounts:AiAccount[]=[],connections:AiConnection[]=[],requests:AiRequest[]=[];
 const ids=new Set<string>();
 const fresh=(value:unknown,pattern:RegExp):value is string=>{
   if(typeof value!=="string"||!pattern.test(value)||ids.has(value))return false;
   ids.add(value);return true;
 };
 for(const raw of top.accounts){
   const row=rowOf(raw);
   if(!row||!fresh(row.id,/^aipr?_[0-9a-f]{8,64}$/)||typeof row.name!=="string"||!NAME.test(row.name)
     ||typeof row.state!=="string"||!STATES.has(row.state)||!Array.isArray(row.rules)
     ||typeof row.connections!=="number"||!Number.isInteger(row.connections)||row.connections<0)return null;
   const rules=[];
   for(const item of row.rules){
     const rule=rowOf(item);
     if(!rule||typeof rule.name!=="string"||typeof rule.enabled!=="boolean")return null;
     rules.push({name:text(rule.name,128),enabled:rule.enabled});
   }
   const limit=row.command_timeout_seconds;
   accounts.push({id:row.id,name:row.name,description:text(row.description,256),
     mcp:row.kind==="mcp-account",state:row.state,ready:row.state==="ready",
     enabled:row.state!=="disabled"&&row.state!=="revoked",
     lastSignIn:when(row.last_authenticated_at,"Never"),expires:when(row.expires_at,"Never"),
     commandTimeout:typeof limit==="number"&&Number.isInteger(limit)?limit:null,
     connections:row.connections,rules});
 }
 for(const raw of top.connections){
   const row=rowOf(raw);
   if(!row||!fresh(row.id,/^aic_[0-9a-f]{16}$/)||typeof row.identity!=="string"||!NAME.test(row.identity)
     ||typeof row.state!=="string"||!CONNECTION_STATES.has(row.state))return null;
   connections.push({id:row.id,identity:row.identity,client:text(row.client_name,128)||"Unnamed client",
     host:text(row.redirect_host,253),state:row.state,approvedBy:text(row.approved_by,128),
     created:when(row.created_at,"UNKNOWN"),lastUsed:when(row.last_used_at,"Never")});
 }
 for(const raw of top.requests){
   const row=rowOf(raw);
   if(!row||!fresh(row.id,/^oap_[0-9a-f]{8,64}$/)
     ||(row.identity!==null&&(typeof row.identity!=="string"||!NAME.test(row.identity))))return null;
   requests.push({id:row.id,client:text(row.client_name,128)||"Unnamed client",
     host:text(row.redirect_host,253)||"UNKNOWN",source:text(row.source_ip,64)||"UNKNOWN",
     identity:row.identity as string|null,expires:when(row.expires_at,"UNKNOWN")});
 }
 return {accounts,connections,requests,endpoint:text(top.endpoint,300)};
}

/** What the account can reach, without guessing past the rules Core listed. */
export function accessLabel(account:AiAccount):string{
 const enabled=account.rules.filter(rule=>rule.enabled);
 if(enabled.length)return enabled.slice(0,3).map(rule=>rule.name).join(", ")
   +(enabled.length>3?" +"+(enabled.length-3):"");
 const off=account.rules.length?"All its rules are disabled":"No rule names it";
 return account.mcp?off+" · every request is denied":off;
}

/** Accounts an Admin may pick for a sign-in that names no identity. */
export function approvable(accounts:AiAccount[]):AiAccount[]{
 return accounts.filter(row=>row.ready||(row.mcp&&row.state==="waiting for first sign-in"));
}

/** ISO time for the end of a local calendar day, or null when the day is not usable. */
export function endOfDay(day:string,now:Date=new Date()):string|null{
 const match=/^(\d{4})-(\d{2})-(\d{2})$/.exec(day);
 if(!match)return null;
 const date=new Date(Number(match[1]),Number(match[2])-1,Number(match[3]),23,59,59);
 if(date.getMonth()!==Number(match[2])-1||date.getDate()!==Number(match[3])||date<=now)return null;
 return date.toISOString().replace(/\.\d{3}Z$/,"Z");
}

/** A change counts as done only when Core names the same account and operation. */
export function observedAiReceipt(result:unknown,expected:{id?:string,name?:string,operation:string}):number|null{
 const row=rowOf(result);
 if(!row||typeof row.id!=="string"||!row.id)return null;
 if(expected.id!==undefined&&row.id!==expected.id)return null;
 if(expected.name!==undefined&&row.name!==expected.name)return null;
 if(row.operation!==expected.operation)return null;
 return typeof row.revision==="number"&&Number.isInteger(row.revision)&&row.revision>0?row.revision:null;
}
export function observedDecision(result:unknown,requestId:string,status:"approved"|"denied"):boolean{
 const row=rowOf(result);
 return !!row&&row.request_id===requestId&&row.status===status;
}
