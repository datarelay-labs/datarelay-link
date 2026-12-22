//! Main-process systemd notification, derived only from fresh completed
//! control-adapter supervisor scans. No execution/policy authority here.
use crate::control_transport::ControlTransport;
use serde_json::Value;
use std::{env, os::unix::net::UnixDatagram, time::{Duration, Instant}};
#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt;

pub struct OwnerWatchdog {
    unit: String,
    invocation: String,
    address: String,
    sequence: u64,
    last: Instant,
}

impl OwnerWatchdog {
    pub fn from_environment() -> Result<Option<Self>, String> {
        let unit = match env::var("DRLINK_MCP_NATIVE_OWNER_UNIT") {
            Ok(value) if !value.is_empty() => value,
            Err(env::VarError::NotPresent) => {
                if env::var_os("WATCHDOG_USEC").is_some() {
                    return Err("watchdog configured without native owner".into());
                }
                return Ok(None);
            }
            _ => return Err("invalid native owner selection".into()),
        };
        let invocation = env::var("INVOCATION_ID").unwrap_or_default();
        let address = env::var("NOTIFY_SOCKET").unwrap_or_default();
        let pid = std::process::id().to_string();
        if !unit.ends_with(".service") || !unit.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.@-".contains(&b))
            || invocation.len()!=32 || !invocation.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || !(address.starts_with('/') || address.starts_with('@')) || address.len()>107
            || env::var("WATCHDOG_USEC").as_deref()!=Ok("6000000")
            || env::var("WATCHDOG_PID").unwrap_or(pid.clone())!=pid {
            return Err("native systemd watchdog context invalid".into());
        }
        Ok(Some(Self {unit, invocation, address, sequence:0, last:Instant::now()}))
    }

    pub fn unit(&self) -> &str { &self.unit }

    fn accept(&mut self, reply: &Value) -> bool {
        let Some(proof)=reply.get("proof") else {return false};
        let Some(sequence)=proof.get("sequence").and_then(Value::as_u64) else {return false};
        if reply.get("ok").and_then(Value::as_bool)!=Some(true)
            || sequence<=self.sequence
            || proof.get("owner_pid").and_then(Value::as_u64)!=Some(std::process::id() as u64)
            || proof.get("invocation").and_then(Value::as_str)!=Some(self.invocation.as_str())
            || !matches!(proof.get("age_ms").and_then(Value::as_u64),Some(0..=1500)) {
            return false;
        }
        self.sequence=sequence;
        true
    }

    fn notify(&mut self, payload: &[u8]) -> Result<(),String> {
        let sock=UnixDatagram::unbound().map_err(|_| "cannot open systemd notification socket")?;
        sock.set_write_timeout(Some(Duration::from_millis(200)))
            .map_err(|_| "cannot bound systemd notification")?;
        let sent=if let Some(name)=self.address.strip_prefix('@') {
            #[cfg(target_os = "linux")]
            { let addr=std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())
                .map_err(|_| "invalid abstract notification socket")?;
              sock.send_to_addr(payload,&addr) }
            #[cfg(not(target_os = "linux"))]
            { let _=name; return Err("native watchdog requires Linux".into()); }
        } else {sock.send_to(payload,&self.address)};
        if sent.ok()!=Some(payload.len()) {return Err("systemd notification failed".into());}
        self.last=Instant::now();
        Ok(())
    }

    pub async fn activate(&mut self, control:&ControlTransport, child_pid:u32)->Result<(),String>{
        if child_pid==0 {return Err("control adapter PID unavailable".into());}
        let start=Instant::now();
        while start.elapsed()<Duration::from_secs(4) {
            if let Ok(reply)=control.owner_sweep(child_pid).await {
                if self.accept(&reply) {return self.notify(b"READY=1\nWATCHDOG=1");}
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Err("no verified completed native owner sweep at startup".into())
    }
}

pub async fn maintain(owner:Option<OwnerWatchdog>,control:&ControlTransport,child_pid:u32)->Result<(),String>{
    let Some(mut owner)=owner else {return std::future::pending().await};
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        // Never resurrect an owner after losing its notification budget.
        if owner.last.elapsed()>=Duration::from_secs(4) {return Err("native owner sweep deadline expired".into());}
        if let Ok(reply)=control.owner_sweep(child_pid).await {
            if owner.last.elapsed()>=Duration::from_secs(4) {return Err("native owner sweep deadline expired".into());}
            if owner.accept(&reply) {owner.notify(b"WATCHDOG=1")?;}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_advancing_fresh_same_invocation_proof_is_accepted(){
        let mut owner=OwnerWatchdog{unit:"fixture.service".into(),invocation:"a".repeat(32),
            address:"/unused".into(),sequence:0,last:Instant::now()};
        let proof=|seq,age,pid,invocation:&str| serde_json::json!({"ok":true,"proof":{
            "sequence":seq,"age_ms":age,"owner_pid":pid,"invocation":invocation}});
        let pid=std::process::id();
        let invocation="a".repeat(32);
        assert!(owner.accept(&proof(1,0,pid,&invocation)));
        assert!(!owner.accept(&proof(1,0,pid,&invocation)));
        assert!(!owner.accept(&proof(2,1501,pid,&invocation)));
        assert!(!owner.accept(&proof(2,0,pid+1,&invocation)));
        assert!(!owner.accept(&proof(2,0,pid,&"b".repeat(32))));
        assert!(owner.accept(&proof(2,1,pid,&invocation)));
    }
}
