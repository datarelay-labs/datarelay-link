import React,{useEffect,useRef,useState} from "react";
import {endpointSummary,observedProxyUserReceipt,observedProxyUsers,passwordProblem,statusLabel,
  type ProxyEndpoint,type ProxyUser} from "./uxb-proxy-users";

type Api=(path:string,options?:any)=>Promise<any>;

/** Two boxes for a new password. The value lives only in component state and is
 * cleared after every attempt, whatever its result. */
function PasswordFields({password,repeat,onPassword,onRepeat,disabled}:{
  password:string,repeat:string,onPassword:(value:string)=>void,onRepeat:(value:string)=>void,disabled:boolean,
}){
  const problem=passwordProblem(password,repeat);
  return <>
    <label className="dr-field"><span>Password</span>
      <input type="password" autoComplete="new-password" value={password} disabled={disabled}
        onChange={e=>onPassword(e.target.value)} aria-describedby="dr-proxy-password-help"/></label>
    <label className="dr-field"><span>Repeat password</span>
      <input type="password" autoComplete="new-password" value={repeat} disabled={disabled}
        onChange={e=>onRepeat(e.target.value)} aria-describedby="dr-proxy-password-help"/></label>
    <p id="dr-proxy-password-help" className="muted" role="status">
      {problem||"At least 12 characters. It cannot be shown again after you save it."}</p>
  </>;
}

export function ProxyUsersPanel({api,onNavigate}:{api:Api,onNavigate:(id:string,group?:string,context?:any)=>void}){
  const [users,setUsers]=useState<ProxyUser[]>([]),[endpoint,setEndpoint]=useState<ProxyEndpoint|null>(null);
  const [state,setState]=useState<"loading"|"ready"|"unknown">("loading");
  const [error,setError]=useState(""),[message,setMessage]=useState("");
  const [name,setName]=useState(""),[description,setDescription]=useState("");
  const [password,setPassword]=useState(""),[repeat,setRepeat]=useState("");
  const [changing,setChanging]=useState<ProxyUser|null>(null);
  const [busy,setBusy]=useState(false);
  const inFlight=useRef(false);

  async function refresh(){
    try{
      const observed=observedProxyUsers(await api("/api/v1/proxy-users"));
      if(!observed)throw new Error("Core returned a Proxy User list this page cannot verify.");
      setUsers(observed.users);setEndpoint(observed.endpoint);setState("ready");
    }catch(e:any){
      setUsers([]);setEndpoint(null);setState("unknown");
      setError(String(e.message||e));
    }
  }
  useEffect(()=>{void refresh()},[]);

  async function send(path:string,body:any,expected:{id?:string,name?:string,operation:string},done:string){
    if(inFlight.current)return;
    inFlight.current=true;setBusy(true);setError("");setMessage("");
    try{
      const result=await api(path,{method:"POST",body:JSON.stringify(body)});
      const revision=observedProxyUserReceipt(result,expected);
      if(revision===null)throw new Error("Core did not confirm the change.");
      setMessage(done+" Revision "+revision+".");
      setName("");setDescription("");setChanging(null);
    }catch(e:any){
      setError(String(e.message||e)+" Check the list below before you try again.");
    }finally{
      setPassword("");setRepeat("");
      await refresh();
      inFlight.current=false;setBusy(false);
    }
  }
  const passwordReady=!!password&&!passwordProblem(password,repeat);
  function create(e:React.FormEvent){
    e.preventDefault();
    if(!name.trim()||!passwordReady)return;
    void send("/api/v1/proxy-users",{name:name.trim(),description:description.trim(),password},
      {name:name.trim(),operation:"create"},"Proxy User "+name.trim()+" created.");
  }
  function changePassword(e:React.FormEvent){
    e.preventDefault();
    if(!changing||!passwordReady)return;
    void send("/api/v1/proxy-users/password",{id:changing.id,password},
      {id:changing.id,operation:"password-change"},"Password of "+changing.name+" changed.");
  }
  function setStatus(user:ProxyUser,status:"active"|"disabled"|"revoked"){
    const used=user.rules.filter(rule=>rule.enabled).map(rule=>rule.name).join(", ");
    const question={
      active:"Enable "+user.name+"? It can pass these rules again: "+(used||"none")+".",
      disabled:"Disable "+user.name+"? Its requests are denied until you enable it.",
      revoked:"Revoke "+user.name+"? Its password is erased and this cannot be undone.",
    }[status];
    if(!window.confirm(question))return;
    const operation={active:"enable",disabled:"disable",revoked:"revoke"}[status];
    void send("/api/v1/proxy-users/status",{id:user.id,status,confirm:true},
      {id:user.id,operation},user.name+": "+statusLabel(status)+".");
  }
  function remove(user:ProxyUser){
    if(!window.confirm("Delete "+user.name+"? This cannot be undone."))return;
    void send("/api/v1/proxy-users/delete",{id:user.id},
      {id:user.id,operation:"delete"},"Proxy User "+user.name+" deleted.");
  }

  return <div data-testid="proxy-users">
    <section className="dr-page-intro"><div><p className="dr-eyebrow">Access</p><h2>Proxy users</h2>
      <p className="muted">An Internet Access rule can ask for a name and password as well as its source, destination and service.
        A correct password never opens anything the rule does not list. These are not Web console accounts.</p></div>
      <button type="button" className="secondary" onClick={()=>onNavigate("policies","access",{plane:"internet"})}>Internet Access rules →</button></section>
    {error&&<div className="error" role="alert">{error}</div>}
    {message&&<div className="notice" role="status">{message}</div>}
    {state!=="ready"?<section className="card" role={state==="loading"?"status":"alert"}>
      <h3>{state==="loading"?"Loading Proxy Users":"Proxy Users · UNKNOWN"}</h3>
      <p>{state==="loading"?"Reading the list from Core.":"The list could not be read. This does not mean there are no Proxy Users."}</p>
      {state==="unknown"&&<button type="button" className="secondary" onClick={()=>{setError("");void refresh()}}>Read again</button>}
    </section>:<>
      {endpoint&&<section className="card" aria-label="TLS proxy port"><h3>Where clients sign in</h3>
        <p><strong>{endpoint.address||"UNKNOWN"}</strong></p>
        <p role="status">{endpointSummary(endpoint)}</p>
        <p className="muted">Clients must trust this server's CA certificate. The plain proxy port never accepts a password.</p></section>}
      <section className="card"><h3>Users</h3>
        {users.length===0?<p>There are no Proxy Users yet. Create one below, then name it in an Internet Access rule.</p>:
        <div className="dr-table-scroll" tabIndex={0} role="group" aria-label="Proxy users"><table>
          <thead><tr><th>Name</th><th>Status</th><th>Rules that name it</th><th>Password changed</th><th>Actions</th></tr></thead>
          <tbody>{users.map(user=><tr key={user.id}>
            <td><strong>{user.name}</strong>{user.description&&<div className="muted">{user.description}</div>}</td>
            <td>{statusLabel(user.status)}</td>
            <td>{user.rules.length?user.rules.map(rule=>rule.name+(rule.enabled?"":" (disabled)")).join(", "):"None"}</td>
            <td>{user.passwordChanged}</td>
            <td><div className="toolbar">
              {user.status!=="revoked"&&<button type="button" className="secondary" disabled={busy}
                onClick={()=>{setChanging(user);setPassword("");setRepeat("");setMessage("");setError("")}}>Change password</button>}
              {user.status==="disabled"&&<button type="button" className="secondary" disabled={busy} onClick={()=>setStatus(user,"active")}>Enable</button>}
              {(user.status==="active"||user.status==="invalid")&&<button type="button" className="secondary" disabled={busy} onClick={()=>setStatus(user,"disabled")}>Disable</button>}
              {user.status!=="revoked"&&<button type="button" className="danger" disabled={busy} onClick={()=>setStatus(user,"revoked")}>Revoke</button>}
              {user.rules.length===0&&<button type="button" className="danger" disabled={busy} onClick={()=>remove(user)}>Delete</button>}
            </div></td></tr>)}</tbody></table></div>}
        {users.some(user=>user.rules.length>0)&&<p className="muted">A user that a rule names cannot be deleted. Remove it from the rule first.</p>}
      </section>
      {changing?<section className="card" aria-label="Change password"><h3>Change the password of {changing.name}</h3>
        <p className="muted">The old password stops working at once.</p>
        <form className="dr-p0-form" onSubmit={changePassword}>
          <PasswordFields password={password} repeat={repeat} onPassword={setPassword} onRepeat={setRepeat} disabled={busy}/>
          <div className="toolbar"><button type="submit" className="primary" disabled={busy||!passwordReady}>Change password</button>
            <button type="button" className="secondary" disabled={busy} onClick={()=>{setChanging(null);setPassword("");setRepeat("")}}>Cancel</button></div>
        </form></section>:
      <section className="card" aria-label="Create Proxy User"><h3>Create a Proxy User</h3>
        <form className="dr-p0-form" onSubmit={create}>
          <label className="dr-field"><span>Name</span><input value={name} disabled={busy} maxLength={64} autoComplete="off"
            onChange={e=>setName(e.target.value)} placeholder="build-server"/></label>
          <label className="dr-field"><span>Description (optional)</span><input value={description} disabled={busy} maxLength={256}
            onChange={e=>setDescription(e.target.value)}/></label>
          <PasswordFields password={password} repeat={repeat} onPassword={setPassword} onRepeat={setRepeat} disabled={busy}/>
          <button type="submit" className="primary" disabled={busy||!name.trim()||!passwordReady}>Create Proxy User</button>
        </form></section>}
    </>}
  </div>;
}
