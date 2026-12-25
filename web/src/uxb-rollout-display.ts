import {requireObservedRolloutPreview} from "./uxb-menu-evidence";

/** M2/R6: even after matching the Core read-only Preview request, values
 * sourced from Agent inventory are not trusted presentation text.
 * Never upgrade the source's NOT_VERIFIED artifact identity into Apply
 * authority. Do not export nested Core/Agent records to the browser view.
 */
const RESOURCE=/^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,159}$/;
const VERSION=/^[A-Za-z0-9][A-Za-z0-9._+:-]{0,63}$/;
const PLATFORM=/^[A-Za-z0-9][A-Za-z0-9._+:-]{0,63}$/;
export type RolloutBatch={phase:"CANARY"|"WAVE",batch:number,targets:string[]};
/** Same order as the Core claim barrier: sorted Canaries, then sorted Hosts. */
export function expectedRolloutBatches(
  targets:string[],canaries:string[],wave:number
):RolloutBatch[]{
  const canary=[...new Set(canaries)].sort();
  const rest=targets.filter(id=>!canary.includes(id)).sort();
  const out:RolloutBatch[]=[];
  for(const [phase,hosts] of [["CANARY",canary],["WAVE",rest]] as const)
    for(let i=0;i<hosts.length;i+=wave)
      out.push({phase,batch:i/wave+1,targets:hosts.slice(i,i+wave)});
  return out;
}
export type ObservedRolloutProgress={
  phase:string,halt_reason:string,reported_success_count:number,failed_count:number,
  queued_count:number,running_count:number,cancelled_count:number,
  update_outcome_qualification:"NOT_VERIFIED",post_update_health_verified:false,
  rollback_verified:false,operator_reconciliation_required:boolean,recovery_guidance:string
};
/** Core scheduler facts for one rollout Job. Counts must add up, and the
 * qualification flags must still say NOT VERIFIED: this Core cannot prove an
 * installed Agent, its Health or a rollback, so any other claim is unverified. */
export function observedRolloutProgress(value:unknown,targetCount:number):ObservedRolloutProgress|null{
  if(!value||typeof value!=="object"||Array.isArray(value))return null;
  const p=value as Record<string,any>;
  const keys=["queued_count","running_count","reported_success_count","failed_count","cancelled_count"];
  if(keys.some(k=>!Number.isSafeInteger(p[k])||p[k]<0)
    ||p.target_count!==targetCount||p.observed_count!==targetCount
    ||keys.reduce((sum,k)=>sum+p[k],0)!==targetCount
    ||!["CANARY","WAVE","PAUSED","HALTED","UNKNOWN"].includes(p.phase)
    ||typeof p.halt_reason!=="string"||!/^[A-Z0-9_]{0,128}$/.test(p.halt_reason)
    ||p.update_outcome_qualification!=="NOT_VERIFIED"
    ||p.post_update_health_verified!==false||p.rollback_verified!==false
    ||typeof p.operator_reconciliation_required!=="boolean"
    ||p.operator_reconciliation_required!==(p.phase==="HALTED"||p.failed_count>0)
    ||typeof p.recovery_guidance!=="string"||!/^[ -~]{0,400}$/.test(p.recovery_guidance))return null;
  return {
    phase:p.phase,halt_reason:p.halt_reason,
    reported_success_count:p.reported_success_count,failed_count:p.failed_count,
    queued_count:p.queued_count,running_count:p.running_count,cancelled_count:p.cancelled_count,
    update_outcome_qualification:"NOT_VERIFIED",post_update_health_verified:false,
    rollback_verified:false,
    operator_reconciliation_required:p.operator_reconciliation_required,
    recovery_guidance:p.recovery_guidance
  };
}
export function observedRolloutPreviewDisplay(payload:unknown,request:unknown):any|null{
 let core:any;
 try{core=requireObservedRolloutPreview(payload,request)}catch{return null}
 const art=core.artifact;
 if(!VERSION.test(art.version)
   ||core.targets.some((id:unknown)=>typeof id!=="string"||!RESOURCE.test(id))
   ||core.canary_targets.some((id:unknown)=>typeof id!=="string"||!RESOURCE.test(id))
   ||core.blocked_targets.some((id:unknown)=>typeof id!=="string"||!RESOURCE.test(id)))
   return null;
 // The batch plan is deterministic. A plan that differs from the requested
 // Hosts, Canaries and wave size is not evidence about this rollout.
 const planned=core.planned_batches===undefined?null
   :expectedRolloutBatches(core.targets,core.canary_targets,core.wave_size);
 if(planned&&JSON.stringify(Array.isArray(core.planned_batches)
   &&core.planned_batches.map((b:any)=>[b?.phase,b?.batch,b?.targets]))!==JSON.stringify(
   planned.map(b=>[b.phase,b.batch,b.targets])))return null;
 const observations=core.target_observations.map((row:any)=>{
   const version=VERSION.test(row.current_version)?row.current_version:"UNKNOWN";
   const platform=PLATFORM.test(row.platform)?row.platform:"UNKNOWN";
   // If an Agent-supplied version is unfit for display, its comparison
   // cannot become positive/negative rollout evidence.
   const relation=version==="UNKNOWN"?"UNKNOWN":row.version_relation;
   return {
     target_id:row.target_id,
     current_version:version,target_version:art.version,platform,
     agent_heartbeat_fresh:row.agent_heartbeat_fresh===true,
     version_relation:relation,provenance:"NOT_VERIFIED",update_available:"UNKNOWN"
   };
 });
 return {
   read_only:true,eligible:core.eligible,ready_to_apply:false,creates_job:false,
   artifact_qualification:"NOT_VERIFIED",
   qualification_note:"Actual Agent artifact provenance, signatures, updater and rollback are NOT VERIFIED.",
   requires_fresh_validation_on_apply:true,
   targets:[...core.targets],target_count:core.target_count,
   blocked_targets:[...core.blocked_targets],
   canary_targets:[...core.canary_targets],
   wave_size:core.wave_size,failure_threshold_percent:core.failure_threshold_percent,
   artifact:{version:art.version,source_ref:art.source_ref,sha256:art.sha256},
   planned_batches:planned,
   target_observations:observations
 };
}
