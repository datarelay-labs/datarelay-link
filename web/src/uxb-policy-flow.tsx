/** Who a rule lets reach what, from the names Core returns with each rule. */
import React from "react";
import {ruleSignInLabel} from "./uxb-proxy-users";

const PLAIN=/^[^\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]{1,160}$/;
export type ObservedPolicyFlow={source:string,destination:string,selector:string};

function names(value:unknown):string{
  if(!Array.isArray(value)||!value.length||value.length>200||
     !value.every(name=>typeof name==="string"&&PLAIN.test(name)))return "UNKNOWN";
  return value.length>3?value.slice(0,3).join(", ")+" +"+(value.length-3)+" more":value.join(", ");
}
export function observedPolicyFlow(row:unknown):ObservedPolicyFlow{
  const item=row&&typeof row==="object"&&!Array.isArray(row)?row as Record<string,unknown>:{};
  return {
    source:names(item.sources),destination:names(item.destinations),
    selector:names(item.plane==="ai"?item.permissions:item.services),
  };
}
export function PolicyFlowCell({row}:{row:unknown}){
  const flow=observedPolicyFlow(row),signIn=ruleSignInLabel(row);
  return <div className="dr-policy-flow">
    <span><strong>{flow.source}</strong> <span aria-hidden="true">→</span><span className="dr-sr-only"> to </span> <strong>{flow.destination}</strong></span>
    <small>{flow.selector}</small>
    {signIn!=="No password"&&signIn!=="Not applicable"&&<small>{signIn}</small>}
  </div>;
}
