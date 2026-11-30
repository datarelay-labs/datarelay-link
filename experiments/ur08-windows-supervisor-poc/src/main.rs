// Isolated fixture-only experiment. Do not use as an installed service.
use std::io;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, PartialEq, Eq)]
enum Failure {
    Blocked(i32),
    Launch(Option<i32>),
    Exit(Option<i32>),
    Timeout,
    RecoveryRequired,
    Paused,
    AlreadyRunning,
    StopUnverified,
}

fn launch_failure(error: io::Error) -> Failure {
    let code = error.raw_os_error();
    #[cfg(windows)]
    if let Some(n @ (5 | 225 | 226 | 577 | 1260)) = code {
        return Failure::Blocked(n);
    }
    if error.kind() == io::ErrorKind::PermissionDenied {
        return Failure::Blocked(code.unwrap_or(-1));
    }
    Failure::Launch(code)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Intent {
    Active,
    Paused,
}

struct OwnedChild(Child);

impl OwnedChild {
    fn running(&mut self) -> Result<bool, Failure> {
        self.0.try_wait().map(|s| s.is_none()).map_err(launch_failure)
    }

    fn stop(&mut self) -> Result<(), Failure> {
        if self.running()? {
            if self.0.kill().is_err() && self.running()? {
                return Err(Failure::StopUnverified);
            }
        }
        self.0.wait().map_err(|_| Failure::StopUnverified)?;
        Ok(())
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn fixture_command(mode: &str) -> Result<Command, Failure> {
    let exe = std::env::current_exe().map_err(launch_failure)?;
    let mut cmd = Command::new(exe);
    cmd.arg(mode)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // No console window; ownership stays with this supervisor.
        cmd.creation_flags(0x08000000);
    }
    Ok(cmd)
}

fn spawn_fixture(mode: &str) -> Result<OwnedChild, Failure> {
    fixture_command(mode)?
        .spawn()
        .map(OwnedChild)
        .map_err(launch_failure)
}

fn probe(mode: &str, timeout: Duration) -> Result<(), Failure> {
    let mut child = spawn_fixture(mode)?;
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.0.try_wait().map_err(launch_failure)? {
            return if status.success() {
                Ok(())
            } else {
                Err(Failure::Exit(status.code()))
            };
        }
        if Instant::now() >= deadline {
            child.stop()?;
            return Err(Failure::Timeout);
        }
        thread::sleep(Duration::from_millis(5));
    }
}

struct Supervisor {
    child: Option<OwnedChild>,
    intent: Intent,
    recovery_pending: bool,
}

impl Supervisor {
    fn new() -> Self {
        Self { child: None, intent: Intent::Active, recovery_pending: false }
    }

    fn running(&mut self) -> Result<bool, Failure> {
        match &mut self.child {
            Some(child) => child.running(),
            None => Ok(false),
        }
    }

    fn stop(&mut self) -> Result<(), Failure> {
        if let Some(child) = &mut self.child {
            child.stop()?;
        }
        self.child = None;
        Ok(())
    }

    fn start(&mut self) -> Result<(), Failure> {
        if self.recovery_pending {
            return Err(Failure::RecoveryRequired);
        }
        if self.intent == Intent::Paused {
            return Err(Failure::Paused);
        }
        if self.running()? {
            return Err(Failure::AlreadyRunning);
        }
        let mut child = spawn_fixture("--fixture-hold")?;
        // Only process survival, never service health.
        thread::sleep(Duration::from_millis(50));
        if !child.running()? {
            return Err(Failure::Exit(child.0.wait().map_err(launch_failure)?.code()));
        }
        self.child = Some(child);
        Ok(())
    }

    fn pause(&mut self) -> Result<(), Failure> {
        self.intent = Intent::Paused;
        self.stop()
    }

    // The caller supplies the already obtained probe result. A real product
    // adapter must own the verified candidate and management transaction.
    fn replace(&mut self, restrictive: bool, probe_result: Result<(), Failure>) -> Result<(), Failure> {
        if self.recovery_pending || self.intent == Intent::Paused {
            return self.start();
        }
        if let Err(error) = probe_result {
            if restrictive {
                self.stop()?;
                self.recovery_pending = true;
            }
            return Err(error);
        }
        self.stop()?;
        if let Err(error) = self.start() {
            self.recovery_pending = true;
            return Err(error);
        }
        Ok(())
    }
}

fn self_test() -> Result<(), Failure> {
    assert_eq!(probe("--fixture-ok", Duration::from_secs(3)), Ok(()));
    assert_eq!(probe("--fixture-fail", Duration::from_secs(3)), Err(Failure::Exit(Some(7))));
    assert_eq!(probe("--fixture-hold", Duration::from_millis(100)), Err(Failure::Timeout));

    let mut supervisor = Supervisor::new();
    supervisor.start()?;
    let original = supervisor.child.as_ref().unwrap().0.id();
    assert_eq!(supervisor.start(), Err(Failure::AlreadyRunning));
    assert_eq!(supervisor.replace(false, Err(Failure::Blocked(5))), Err(Failure::Blocked(5)));
    assert!(supervisor.running()?);
    assert_eq!(supervisor.child.as_ref().unwrap().0.id(), original);
    assert_eq!(supervisor.replace(true, Err(Failure::Blocked(5))), Err(Failure::Blocked(5)));
    assert!(!supervisor.running()?);
    assert_eq!(supervisor.start(), Err(Failure::RecoveryRequired));

    // Test-only clearing of the simulated recovery state; no persistence claim.
    supervisor.recovery_pending = false;
    supervisor.start()?;
    supervisor.pause()?;
    assert!(!supervisor.running()?);
    assert_eq!(supervisor.start(), Err(Failure::Paused));
    supervisor.intent = Intent::Active;
    supervisor.start()?;
    supervisor.replace(false, probe("--fixture-ok", Duration::from_secs(3)))?;
    assert!(supervisor.running()?);
    supervisor.stop()?;
    assert!(!supervisor.running()?);
    supervisor.stop()?;
    println!("UR08_NATIVE_PROCESS_FIXTURE=PASS");
    Ok(())
}

fn probe_benchmark() -> Result<(), Failure> {
    for _ in 0..3 {
        probe("--version", Duration::from_secs(10))?;
    }
    let mut samples = Vec::new();
    for _ in 0..30 {
        let start = Instant::now();
        probe("--version", Duration::from_secs(10))?;
        samples.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    samples.sort_by(f64::total_cmp);
    println!(
        "{{\"mode\":\"rust-owned-probe\",\"samples\":30,\"p50_ms\":{:.3},\"p95_ms\":{:.3}}}",
        samples[14], samples[28]
    );
    Ok(())
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("--fixture-ok" | "--version") => {}
        Some("--fixture-fail") => std::process::exit(7),
        Some("--fixture-hold") => thread::sleep(Duration::from_secs(15)),
        Some("--probe-benchmark") => {
            if let Err(error) = probe_benchmark() {
                eprintln!("UR08_PROBE_BENCHMARK=FAIL {error:?}");
                std::process::exit(1);
            }
        }
        Some("--self-test") => {
            if let Err(error) = self_test() {
                eprintln!("UR08_NATIVE_PROCESS_FIXTURE=FAIL {error:?}");
                std::process::exit(1);
            }
        }
        _ => {
            eprintln!("Experiment only: use --self-test");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn permission_denial_classification() {
        let error = io::Error::new(io::ErrorKind::PermissionDenied, "fixture");
        assert!(matches!(launch_failure(error), Failure::Blocked(_)));
    }
    #[test]
    fn pause_and_recovery_precede_launch() {
        let mut supervisor = Supervisor::new();
        supervisor.intent = Intent::Paused;
        assert_eq!(supervisor.start(), Err(Failure::Paused));
        supervisor.recovery_pending = true;
        assert_eq!(supervisor.start(), Err(Failure::RecoveryRequired));
        assert!(supervisor.child.is_none());
    }
    #[cfg(windows)]
    #[test]
    fn native_windows_policy_codes() {
        for code in [5, 225, 226, 577, 1260] {
            assert_eq!(launch_failure(io::Error::from_raw_os_error(code)), Failure::Blocked(code));
        }
    }
}
