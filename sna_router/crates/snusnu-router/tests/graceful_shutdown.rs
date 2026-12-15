//! Stop signals end the router through its graceful shutdown.
//!
//! The router runs an EE attachment without a concentrator on loopback
//! (Linux routes all of 127/8 locally), so it needs neither root nor TAP.

use std::{
    fs,
    net::Ipv4Addr,
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

struct RouterProcess {
    child: Child,
    config: PathBuf,
    log: PathBuf,
}

impl RouterProcess {
    /// Start a router with one EE attachment on 127.99.`subnet`.0/24 and
    /// wait until it listens.
    fn start(subnet: u8) -> Self {
        let pid = std::process::id();
        let ee_ip = Ipv4Addr::new(127, 99, subnet, (pid % 120) as u8 + 1);
        let ee_peer = Ipv4Addr::new(127, 99, subnet, (pid % 120) as u8 + 128);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let stem = std::env::temp_dir().join(format!("snusnu-shutdown-{pid}-{nonce}"));
        let config = stem.with_extension("toml");
        let log = stem.with_extension("log");
        fs::write(
            &config,
            format!(
                "[[hpr_ip]]\nid='ee'\nlocal_ip='{ee_ip}'\npeer_ip='{ee_peer}'\nlocal_cp='SNUSNU.SVC'\n"
            ),
        )
        .unwrap();
        let log_file = fs::File::create(&log).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_snusnu-router"))
            .args(["--config", config.to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(log_file))
            .spawn()
            .unwrap();
        let mut router = Self { child, config, log };
        router.wait_log("standalone EE attachment listening");
        router
    }

    fn log_text(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn wait_log(&mut self, line: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !self.log_text().contains(line) {
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("router exited with {status}: {}", self.log_text());
            }
            assert!(
                Instant::now() < deadline,
                "router never logged {line:?}: {}",
                self.log_text()
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .args([&format!("-{name}"), &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success(), "kill -{name} failed");
    }

    /// The exit status, and how long after `since` it came.
    fn wait_exit(&mut self, since: Instant) -> (ExitStatus, Duration) {
        let deadline = since + Duration::from_secs(10);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return (status, since.elapsed());
            }
            assert!(
                Instant::now() < deadline,
                "router did not stop: {}",
                self.log_text()
            );
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for RouterProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.config);
        let _ = fs::remove_file(&self.log);
    }
}

/// Ctrl-C under `sudo` with `| tee`: sudo relays the SIGINT, then tee
/// dies and sudo hangs up the router's terminal. The SIGHUP is not taken
/// as a second stop request: the router still ends its sessions and links
/// and exits cleanly.
#[test]
fn sigint_then_sighup_still_drains() {
    let mut router = RouterProcess::start((std::process::id() % 80) as u8 + 1);
    let since = Instant::now();
    // Back to back, as sudo sends them. Without a peer the drain is short,
    // so the SIGHUP may find the router gone; it must never hurry it.
    let pid = router.child.id();
    Command::new("sh")
        .args([
            "-c",
            &format!("kill -INT {pid}; kill -HUP {pid} 2>/dev/null"),
        ])
        .status()
        .unwrap();
    let (status, elapsed) = router.wait_exit(since);
    let log = router.log_text();
    assert!(status.success(), "router exited with {status}: {log}");
    assert!(log.contains("graceful shutdown complete"), "{log}");
    assert!(!log.contains("second stop signal"), "{log}");
    assert!(elapsed < Duration::from_secs(6), "took {elapsed:?}");
}

/// A hangup alone (the terminal or the log pipe went away) also stops the
/// router gracefully.
#[test]
fn sighup_alone_drains() {
    let mut router = RouterProcess::start((std::process::id() % 80) as u8 + 81);
    let since = Instant::now();
    router.signal("HUP");
    let (status, _) = router.wait_exit(since);
    let log = router.log_text();
    assert!(status.success(), "router exited with {status}: {log}");
    assert!(log.contains("graceful shutdown complete"), "{log}");
}
