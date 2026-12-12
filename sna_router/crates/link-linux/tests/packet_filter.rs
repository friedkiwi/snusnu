//! A packet port takes only 802.2 LLC frames from the kernel. Other traffic
//! on a busy LAN must not fill its receive buffer and push LLC frames out.

use std::{
    process::Command,
    thread,
    time::{Duration, Instant},
};

use link_linux::packet::{PacketPort, MAX_FRAME_LEN};

struct Veth(String);

impl Drop for Veth {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["link", "del", &self.0]).status();
    }
}

fn veth(a: &str, b: &str) -> Veth {
    let status = Command::new("ip")
        .args(["link", "add", a, "type", "veth", "peer", "name", b])
        .status()
        .expect("ip command is required");
    assert!(
        status.success(),
        "creating a veth pair requires CAP_NET_ADMIN"
    );
    let pair = Veth(a.into());
    for device in [a, b] {
        let status = Command::new("ip")
            .args(["link", "set", "dev", device, "up"])
            .status()
            .expect("ip command is required");
        assert!(status.success(), "bringing {device} up failed");
    }
    pair
}

fn ethernet(type_or_length: u16, marker: u8) -> Vec<u8> {
    let mut bytes = vec![0x02, 0x53, 0x4e, 0, 0, 1, 0x02, 0, 0, 0, 0, 2];
    bytes.extend_from_slice(&type_or_length.to_be_bytes());
    bytes.extend_from_slice(&[4, 4, 0xe3, marker]);
    bytes.resize(60, 0);
    bytes
}

#[test]
#[ignore = "requires CAP_NET_ADMIN and CAP_NET_RAW; run the built test binary with sudo --ignored"]
fn ip_traffic_never_reaches_an_llc_port_and_cannot_crowd_out_llc() {
    let suffix = format!("{:05x}", std::process::id() & 0xf_ffff);
    let (near, far) = (format!("pf{suffix}a"), format!("pf{suffix}b"));
    let _pair = veth(&near, &far);
    let receiver = PacketPort::open(&near).expect("open receiving port");
    let sender = PacketPort::open(&far).expect("open sending port");

    // Far more IPv4 frames than a socket buffer holds, then one LLC frame.
    for _ in 0..20_000 {
        sender
            .send_frame(&ethernet(0x0800, 0))
            .expect("send IPv4 frame");
    }
    sender
        .send_frame(&ethernet(4, 0x5a))
        .expect("send LLC frame");

    let mut frame = [0u8; MAX_FRAME_LEN];
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut received = Vec::new();
    while Instant::now() < deadline {
        match receiver.receive_frame(&mut frame) {
            Ok(length) => received.push(frame[..length].to_vec()),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if !received.is_empty() {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("receive failed: {error}"),
        }
    }
    assert_eq!(received.len(), 1, "only the LLC frame reaches the port");
    assert_eq!(&received[0][12..18], &[0, 4, 4, 4, 0xe3, 0x5a]);
}
