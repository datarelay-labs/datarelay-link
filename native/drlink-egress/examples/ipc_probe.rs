//! Test-only interop probe. Never installed or used as a policy authority.
#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{
        io::{Read, Write},
        os::fd::{BorrowedFd, RawFd},
    };
    let mut args = std::env::args().skip(1);
    let fd: RawFd = args.next().ok_or("missing inherited test fd")?.parse()?;
    let uid: u32 = args.next().ok_or("missing test uid")?.parse()?;
    if fd < 3 || args.next().is_some() {
        return Err("invalid test arguments".into());
    }
    let channel = unsafe { BorrowedFd::borrow_raw(fd) };
    let mut got = drlink_egress::ipc::receive(channel, uid)?;
    assert_eq!(got.handoff.session, [b'x'; 16]);
    assert_eq!(got.handoff.revision, 42);
    got.client
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))?;
    got.client
        .set_write_timeout(Some(std::time::Duration::from_secs(2)))?;
    got.upstream
        .set_write_timeout(Some(std::time::Duration::from_secs(2)))?;
    let mut data = [0; 4];
    got.client.read_exact(&mut data)?;
    assert_eq!(&data, b"test");
    got.upstream.write_all(&data)?;
    got.client.write_all(b"okay")?;
    println!("NRA_IPC_TRANSFER=PASS");
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {}
