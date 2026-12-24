import React,{useEffect,useRef,useState} from "react";
import {accessLabel,approvable,endOfDay,observedAiAccounts,observedAiReceipt,observedDecision,
  type AiAccount,type AiConnection,type AiRequest,type AiView} from "./uxb-ai-accounts";

type Api=(path:string,options?:any)=>Promise<any>;
const sentence=(value:string)=>value.charAt(0).toUpperCase()+value.slice(1);

export function AiAccountsPanel({api,onNavigate}:{api:Api,onNavigate:(id:string,group?:string,context?:any)=>void}){
  const [view,setView]=useState<AiView|null>(null);
  const [state,setState]=useState<"loading"|"ready"|"unknown">("loading");
  const [error,setError]=useState(""),[message,setMessage]=useState("");
  const [name,setName]=useState(""),[description,setDescription]=useState(""),[day,setDay]=useState("");
  const [chosen,setChosen]=useState<Record<string,string>>({});
  const [changing,setChanging]=useState<AiAccount|null>(null);
  const [newDay,setNewDay]=useState(""),[limit,setLimit]=useState("");
  const [busy,setBusy]=useState(false);
  const inFlight=useRef(false);

  async function refresh(){
    try{
      const observed=observedAiAccounts(await api("/api/v1/ai-accounts"));
      if(!observed)throw new Error("Core returned a list this page cannot verify.");
      setView(observed);setState("ready");
    }catch(e:any){
      setView(null);setState("unknown");
      setError(String(e.message||e));
    }
  }
  useEffect(()=>{void refresh()},[]);

  async function send(path:string,body:any,confirmed:(result:any)=>boolean,done:string,after?:()=>void){
    if(inFlight.current)return;
    inFlight.current=true;setBusy(true);setError("");setMessage("");
    try{
      const result=await api(path,{method:"POST",body:JSON.stringify(body)});
      if(!confirmed(result))throw new Error("Core did not confirm the change.");
      setMessage(done);
      after?.();
    }catch(e:any){
      setError(String(e.message||e)+" Check the lists below before you try again.");
    }finally{
      await refresh();
      inFlight.current=false;setBusy(false);
    }
  }
  function create(e:React.FormEvent){
    e.preventDefault();
    const label=name.trim(),expires=day?endOfDay(day):undefined;
    if(!label||expires===null)return;
    void send("/api/v1/ai-accounts",{name:label,description:description.trim(),expires_at:expires},
      result=>observedAiReceipt(result,{name:label,operation:"create"})!==null,
      "Account "+label+" created. It has no access until a rule names it.",
      ()=>{setName("");setDescription("");setDay("")});
  }
  function update(account:AiAccount,change:any,question:string,done:string){
    if(question&&!window.confirm(question))return;
    void send("/api/v1/ai-accounts/update",{id:account.id,confirm:true,...change},
      result=>observedAiReceipt(result,{id:account.id,operation:"update"})!==null,done,()=>setChanging(null));
  }
  function saveLimits(e:React.FormEvent){
    e.preventDefault();
    if(!changing)return;
    const change:any={},expires=newDay?endOfDay(newDay):undefined;
    if(expires===null)return;
    if(expires)change.expires_at=expires;
    if(limit)change.command_timeout=Number(limit);
    if(Object.keys(change).length)update(changing,change,"",changing.name+": limits saved.");
  }
  function approve(request:AiRequest){
    const id=chosen[request.id],account=view?.accounts.find(row=>row.id===id);
    if(!account)return;
    if(!window.confirm("Let this client act as "+account.name+"? Its access: "+accessLabel(account)
      +". Approve only if "+account.name+" told you they started it."))return;
    void send("/api/v1/ai-accounts/approve",{request_id:request.id,id:account.id},
      result=>observedDecision(result,request.id,"approved"),
      "Approved for "+account.name+". The connection appears once the client finishes signing in.");
  }
  function deny(request:AiRequest){
    void send("/api/v1/ai-accounts/deny",{request_id:request.id},
      result=>observedDecision(result,request.id,"denied"),"Sign-in denied.");
  }
  function disconnect(row:AiConnection){
    if(!window.confirm("Disconnect "+row.client+" of "+row.identity+"? Other connections stay."))return;
    void send("/api/v1/ai-accounts/disconnect",{connection_id:row.id},
      result=>observedAiReceipt(result,{name:row.identity,operation:"disconnect"})!==null,
      row.client+" of "+row.identity+" disconnected.");
  }

  const options=view?approvable(view.accounts):[];
  return <div data-testid="ai-accounts">
    <section className="dr-page-intro"><div><p className="dr-eyebrow">Access</p><h2>AI accounts</h2>
      <p className="muted">Give each person who connects ChatGPT, Claude or another MCP client their own account.
        Signing in only shows who they are. An AI Access rule decides which servers and actions they get.</p></div>
      <button type="button" className="secondary" onClick={()=>onNavigate("policies","access",{plane:"ai"})}>AI Access rules →</button></section>
    {error&&<div className="error" role="alert">{error}</div>}
    {message&&<div className="notice" role="status">{message}</div>}
    {state!=="ready"||!view?<section className="card" role={state==="loading"?"status":"alert"}>
      <h3>{state==="loading"?"Loading AI accounts":"AI accounts · UNKNOWN"}</h3>
      <p>{state==="loading"?"Reading the list from Core.":"The list could not be read. This does not mean nobody is connected."}</p>
      {state==="unknown"&&<button type="button" className="secondary" onClick={()=>{setError("");void refresh()}}>Read again</button>}
    </section>:<>
      <section className="card" aria-label="Waiting for approval"><div className="toolbar"><h3>Waiting for approval</h3>
        <button type="button" className="secondary" disabled={busy} onClick={()=>{setError("");setMessage("");void refresh()}}>Refresh</button></div>
        {view.requests.length===0?<p>No sign-in is waiting. A request appears here when someone connects an MCP client
          {view.endpoint?<> to <code>{view.endpoint}</code></>:" to this server"}.</p>:<>
        <p className="muted">The client chooses its own name, so it proves nothing. Ask the person before you approve.</p>
        <div className="dr-table-scroll" tabIndex={0} role="group" aria-label="Sign-in requests"><table>
          <thead><tr><th>Client says it is</th><th>Returns to</th><th>From</th><th>Expires</th><th>Sign in as</th><th>Decision</th></tr></thead>
          <tbody>{view.requests.map(row=>{
            const fixed=row.identity?view.accounts.find(item=>item.name===row.identity):undefined;
            const value=chosen[row.id]||"";
            return <tr key={row.id}><td>{row.client}</td><td>{row.host}</td><td>{row.source}</td><td>{row.expires}</td>
              <td><select aria-label={"Account for "+row.client} value={value} disabled={busy}
                onChange={e=>setChosen({...chosen,[row.id]:e.target.value})}>
                <option value="">Choose an account</option>
                {(row.identity?(fixed?[fixed]:[]):options).map(item=><option key={item.id} value={item.id}>{item.name}</option>)}
              </select></td>
              <td><div className="toolbar">
                <button type="button" className="primary" disabled={busy||!value} onClick={()=>approve(row)}>Approve</button>
                <button type="button" className="danger" disabled={busy} onClick={()=>deny(row)}>Deny</button></div></td></tr>;
          })}</tbody></table></div></>}
      </section>
      <section className="card"><h3>Accounts</h3>
        {view.accounts.length===0?<p>There are no accounts yet. Create one below for each person.</p>:
        <div className="dr-table-scroll" tabIndex={0} role="group" aria-label="AI accounts"><table>
          <thead><tr><th>Name</th><th>State</th><th>AI Access rules</th><th>Connections</th><th>Last sign-in</th><th>Expires</th><th>Actions</th></tr></thead>
          <tbody>{view.accounts.map(row=><tr key={row.id}>
            <td><strong>{row.name}</strong>{row.description&&<div className="muted">{row.description}</div>}
              {!row.mcp&&<div className="muted">Follows the AI Access policy mode</div>}</td>
            <td>{sentence(row.state)}</td><td>{accessLabel(row)}</td><td>{row.connections}</td>
            <td>{row.lastSignIn}</td><td>{row.expires}</td>
            <td><div className="toolbar">
              {row.state!=="revoked"&&<button type="button" className="secondary" disabled={busy}
                onClick={()=>{setChanging(row);setNewDay("");setLimit("");setError("");setMessage("")}}>Limits</button>}
              {row.state==="disabled"&&<button type="button" className="secondary" disabled={busy}
                onClick={()=>update(row,{enabled:true},"Enable "+row.name+"? They sign in again with your approval. Access: "+accessLabel(row)+".",row.name+" enabled.")}>Enable</button>}
              {row.enabled&&<button type="button" className="danger" disabled={busy}
                onClick={()=>update(row,{enabled:false},"Disable "+row.name+"? Every connection of this account ends now.",row.name+" disabled.")}>Disable</button>}
            </div></td></tr>)}</tbody></table></div>}
      </section>
      {changing&&<section className="card" aria-label="Account limits"><h3>Limits of {changing.name}</h3>
        <form className="dr-p0-form" onSubmit={saveLimits}>
          <label className="dr-field"><span>Last day of access (now: {changing.expires})</span>
            <input type="date" value={newDay} disabled={busy} onChange={e=>setNewDay(e.target.value)}/></label>
          {newDay&&!endOfDay(newDay)&&<p role="alert">Choose today or a later day.</p>}
          <label className="dr-field"><span>Stop a command after, in seconds (now: {changing.commandTimeout??"default"})</span>
            <input type="number" min={1} max={3600} step={1} value={limit} disabled={busy} onChange={e=>setLimit(e.target.value)}/></label>
          <div className="toolbar"><button type="submit" className="primary" disabled={busy||(!newDay&&!limit)||(!!newDay&&!endOfDay(newDay))}>Save limits</button>
            {changing.expires!=="Never"&&<button type="button" className="secondary" disabled={busy}
              onClick={()=>update(changing,{expires_at:"never"},"Remove the end date of "+changing.name+"?",changing.name+": no end date.")}>Remove end date</button>}
            {changing.commandTimeout!==null&&<button type="button" className="secondary" disabled={busy}
              onClick={()=>update(changing,{command_timeout:"default"},"",changing.name+": default command time limit.")}>Use default time limit</button>}
            <button type="button" className="secondary" disabled={busy} onClick={()=>setChanging(null)}>Cancel</button></div>
        </form></section>}
      <section className="card"><h3>Connected clients</h3>
        {view.connections.length===0?<p>No client has signed in.</p>:
        <div className="dr-table-scroll" tabIndex={0} role="group" aria-label="Connected clients"><table>
          <thead><tr><th>Account</th><th>Client says it is</th><th>State</th><th>Last used</th><th>Signed in</th><th>Approved by</th><th>Actions</th></tr></thead>
          <tbody>{view.connections.map(row=><tr key={row.id}>
            <td><strong>{row.identity}</strong></td><td>{row.client}{row.host&&<div className="muted">{row.host}</div>}</td>
            <td>{sentence(row.state)}</td><td>{row.lastUsed}</td><td>{row.created}</td><td>{row.approvedBy||"-"}</td>
            <td>{row.state!=="closed"&&<button type="button" className="danger" disabled={busy} onClick={()=>disconnect(row)}>Disconnect</button>}</td>
          </tr>)}</tbody></table></div>}
      </section>
      <section className="card" aria-label="Create AI account"><h3>Create an account</h3>
        <form className="dr-p0-form" onSubmit={create}>
          <label className="dr-field"><span>Name</span><input value={name} disabled={busy} maxLength={64} autoComplete="off"
            onChange={e=>setName(e.target.value)} placeholder="alice"/></label>
          <label className="dr-field"><span>Description (optional)</span><input value={description} disabled={busy} maxLength={256}
            onChange={e=>setDescription(e.target.value)}/></label>
          <label className="dr-field"><span>Last day of access (optional)</span><input type="date" value={day} disabled={busy}
            onChange={e=>setDay(e.target.value)}/></label>
          {day&&!endOfDay(day)&&<p role="alert">Choose today or a later day.</p>}
          <p className="muted">Next, create an AI Access WHITELIST rule for this account. Until then every request is denied.</p>
          <button type="submit" className="primary" disabled={busy||!name.trim()||(!!day&&!endOfDay(day))}>Create account</button>
        </form></section>
    </>}
  </div>;
}
