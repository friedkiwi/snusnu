//! Stop signals end the router through its graceful shutdown.
//!
//! The router runs an EE attachment without a concentrator on loopback
//! (Linux routes all of 127/8 locally), so it needs neither root nor TAP.

use std::{
    fs,
    net::Ipv4Addr,
    path::{Path, PathBuf},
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
        let (config, log) = Self::files(subnet);
        let log_file = fs::File::create(&log).unwrap();
        let mut router = Self {
            child: Self::spawn(&config, Stdio::from(log_file)),
            config,
            log,
        };
        router.wait_log("standalone EE attachment listening");
        router
    }

    /// The configuration of a router with one EE attachment on
    /// 127.99.`subnet`.0/24, and a path for its log.
    fn files(subnet: u8) -> (PathBuf, PathBuf) {
        let pid = std::process::id();
        let ee_ip = Ipv4Addr::new(127, 99, subnet, (pid % 120) as u8 + 1);
        let ee_peer = Ipv4Addr::new(127, 99, subnet, (pid % 120) as u8 + 128);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let stem = std::env::temp_dir().join(format!("snusnu-shutdown-{pid}-{nonce}"));
        let config = stem.with_extension("toml");
        fs::write(
            &config,
            format!(
                "[[hpr_ip]]\nid='ee'\nlocal_ip='{ee_ip}'\npeer_ip='{ee_peer}'\nlocal_cp='SNUSNU.SVC'\n"
            ),
        )
        .unwrap();
        (config, stem.with_extension("log"))
    }

    fn spawn(config: &Path, stderr: Stdio) -> Child {
        Command::new(env!("CARGO_BIN_EXE_snusnu-router"))
            .args(["--config", config.to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .unwrap()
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

/// The log's reader stops reading (a `| tee` that died, a terminal that
/// hung up): every log write blocks, the watchdog's own included. The
/// watchdog still ends the stop within its bound.
#[cfg(target_os = "linux")]
#[test]
fn stalled_log_does_not_hold_the_stop_past_its_bound() {
    use std::{
        io::{ErrorKind, Read, Write},
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
    };

    let mut fds = [0; 2];
    // SAFETY: `fds` has room for both pipe ends.
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: pipe2 returned two new descriptors that nothing else owns.
    let (reader, writer) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    // Its own open file description: O_NONBLOCK on it leaves the router's
    // stderr blocking.
    let mut stuffer = fs::OpenOptions::new()
        .write(true)
        .open(format!("/proc/self/fd/{}", writer.as_raw_fd()))
        .unwrap();
    let (config, log) = RouterProcess::files((std::process::id() % 80) as u8 + 161);
    let mut router = RouterProcess {
        child: RouterProcess::spawn(&config, Stdio::from(writer)),
        config,
        log,
    };
    let set_nonblocking = |fd: i32| {
        // SAFETY: plain flag changes on a descriptor this test owns.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            assert!(libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) == 0);
        }
    };
    set_nonblocking(reader.as_raw_fd());
    let mut reader = fs::File::from(reader);
    let mut seen = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !String::from_utf8_lossy(&seen).contains("standalone EE attachment listening") {
        assert!(Instant::now() < deadline, "router never listened");
        if let Some(status) = router.child.try_wait().unwrap() {
            panic!(
                "router exited with {status}: {}",
                String::from_utf8_lossy(&seen)
            );
        }
        let mut chunk = [0; 4096];
        match reader.read(&mut chunk) {
            Ok(count) => seen.extend_from_slice(&chunk[..count]),
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10))
            }
            Err(error) => panic!("log pipe: {error}"),
        }
    }
    // Fill the pipe; the reader end stays open and unread from here on.
    set_nonblocking(stuffer.as_raw_fd());
    loop {
        match stuffer.write(&[b'.'; 4096]) {
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::WouldBlock => break,
            Err(error) => panic!("log pipe: {error}"),
        }
    }
    let since = Instant::now();
    router.signal("TERM");
    let (status, elapsed) = router.wait_exit(since);
    assert_eq!(status.code(), Some(1), "router exited with {status}");
    assert!(elapsed < Duration::from_secs(8), "took {elapsed:?}");
    drop(reader);
}
