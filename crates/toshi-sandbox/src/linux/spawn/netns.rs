//! Network-namespace IPv4 loopback bring-up, host address enumeration, and socat egress bridges.

use std::ffi::OsString;
use std::fs;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use super::folder::find;
use super::linux::inject_status_fds_for_bwrap;
use super::{NOT_FOUND, listening};
use crate::linux::argv::Bridge;
use crate::linux::spawn_ctrl::dies_with_us;

const BRIDGE_WAIT: Duration = Duration::from_secs(5);

/// This machine's own addresses that `full` must not reach from inside the box: every one assigned here but the
/// loopback, link-local, unspecified and multicast ones, which the namespace keeps to itself already.
#[allow(unsafe_code)]
pub(super) fn host_addresses() -> Result<Vec<String>, String> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `head` with a list this call owns until freeifaddrs.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(format!(
            "this machine's addresses: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut addresses = Vec::new();
    let mut at = head;
    while !at.is_null() {
        // SAFETY: `at` is one node of the list getifaddrs made, and `ifa_addr` is the family's own sockaddr.
        let node = unsafe { &*at };
        if !node.ifa_addr.is_null() {
            match unsafe { (*node.ifa_addr).sa_family } as i32 {
                libc::AF_INET => {
                    let address = unsafe { &*(node.ifa_addr as *const libc::sockaddr_in) };
                    let ip = std::net::Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes());
                    if own(ip.into()) {
                        addresses.push(ip.to_string());
                    }
                }
                libc::AF_INET6 => {
                    let address = unsafe { &*(node.ifa_addr as *const libc::sockaddr_in6) };
                    let ip = std::net::Ipv6Addr::from(address.sin6_addr.s6_addr);
                    if own(ip.into()) {
                        addresses.push(ip.to_string());
                    }
                }
                _ => {}
            }
        }
        at = node.ifa_next;
    }
    // SAFETY: the list is this call's to release.
    unsafe { libc::freeifaddrs(head) };
    addresses.sort();
    addresses.dedup();
    Ok(addresses)
}

/// Whether `ip` is one of this machine's own addresses a box must not reach.
pub(crate) fn own(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified() && !v4.is_multicast()
        }
        std::net::IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && v6.segments()[0] & 0xffc0 != 0xfe80
                && v6.to_ipv4_mapped().is_none()
        }
    }
}

/// pasta's command in `full`: makes every address in `addresses` (comma separated, `-` for none) local to this
/// network namespace, then launches `command` (wiring out-of-band status pipes when launching `bwrap`).
pub(super) fn netns(addresses: &str, command: &[OsString]) -> Result<i32, (i32, String)> {
    for address in addresses
        .split(',')
        .filter(|address| !address.is_empty() && *address != "-")
    {
        make_local(address).map_err(|why| (super::FAILED, why))?;
    }
    let (program, args) = command.split_first().ok_or_else(|| {
        (
            super::FAILED,
            "the netns stage names no command".to_string(),
        )
    })?;
    // Wire out-of-band status pipes around bwrap + inner when netns launches bwrap directly.
    if let Some(injected) = inject_status_fds_for_bwrap(program, args)? {
        return Ok(injected);
    }
    let error = Command::new(program).args(args).exec();
    let code = match error.kind() {
        std::io::ErrorKind::NotFound => NOT_FOUND,
        _ => super::FAILED,
    };
    Err((code, format!("{}: {error}", program.to_string_lossy())))
}

/// Netlink's route family, and the message that adds an address.
const NETLINK_ROUTE: libc::c_int = 0;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_CREATE: u16 = 0x400;
/// The attribute that carries an address; `IFA_LOCAL` is its IPv4 twin.
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
/// A host-scope address, the scope `lo` gives itself.
const RT_SCOPE_HOST: u8 = 254;

/// Makes `address` local to this namespace by adding it to `lo`.
#[allow(unsafe_code)]
fn make_local(address: &str) -> Result<(), String> {
    let ip: std::net::IpAddr = address
        .parse()
        .map_err(|error| format!("the host address {address}: {error}"))?;
    let (family, raw, prefix) = match ip {
        std::net::IpAddr::V4(v4) => (libc::AF_INET as u8, v4.octets().to_vec(), 32u8),
        std::net::IpAddr::V6(v6) => (libc::AF_INET6 as u8, v6.octets().to_vec(), 128u8),
    };
    // SAFETY: a plain C string.
    let index = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
    if index == 0 {
        return Err(format!(
            "the loopback interface: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: a plain socket call.
    let socket = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            NETLINK_ROUTE,
        )
    };
    if socket < 0 {
        return Err(format!(
            "the netlink socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    let outcome = add_address(socket, family, prefix, index, &raw);
    // SAFETY: the socket is this call's.
    unsafe { libc::close(socket) };
    outcome.map_err(|why| format!("adding {address} to the namespace's loopback: {why}"))
}

/// Adds one address to `lo` over netlink, tolerating one that is already there.
#[allow(unsafe_code)]
fn add_address(socket: i32, family: u8, prefix: u8, index: u32, raw: &[u8]) -> Result<(), String> {
    // A timeout, so a kernel that never answers fails the spawn instead of hanging it.
    let timeout = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    // SAFETY: the socket is this call's and the timeout is a plain value.
    unsafe {
        libc::setsockopt(
            socket,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            std::ptr::addr_of!(timeout).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    // SAFETY: a plain value, filled by this call only.
    let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    local.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: the socket is this call's and `local` is a plain value.
    let bound = unsafe {
        libc::bind(
            socket,
            std::ptr::addr_of!(local).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if bound != 0 {
        return Err(format!(
            "the netlink address: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut message = vec![0u8; 16]; // the header, filled once its length is known
    message.extend([family, prefix, 0, RT_SCOPE_HOST]);
    message.extend(index.to_ne_bytes());
    push_attribute(&mut message, IFA_ADDRESS, raw);
    if family == libc::AF_INET as u8 {
        push_attribute(&mut message, IFA_LOCAL, raw);
    }
    let len = message.len() as u32;
    message[0..4].copy_from_slice(&len.to_ne_bytes());
    message[4..6].copy_from_slice(&libc::RTM_NEWADDR.to_ne_bytes());
    message[6..8]
        .copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE).to_ne_bytes());
    message[8..12].copy_from_slice(&1u32.to_ne_bytes());
    message[12..16].copy_from_slice(&0u32.to_ne_bytes());
    // SAFETY: a plain value, filled by this call only.
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: the socket is this call's, and `message` and `kernel` outlive the call.
    let sent = unsafe {
        libc::sendto(
            socket,
            message.as_ptr().cast(),
            message.len(),
            0,
            std::ptr::addr_of!(kernel).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(format!(
            "the netlink request: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut reply = [0u8; 4096];
    // SAFETY: the buffer and the socket are this call's.
    let read = unsafe { libc::recv(socket, reply.as_mut_ptr().cast(), reply.len(), 0) };
    if read < 0 {
        return Err(format!(
            "the kernel's answer: {}",
            std::io::Error::last_os_error()
        ));
    }
    let read = read as usize;
    let mut at = 0;
    while at + 16 <= read {
        let len = u32::from_ne_bytes(reply[at..at + 4].try_into().expect("four bytes")) as usize;
        let kind = u16::from_ne_bytes(reply[at + 4..at + 6].try_into().expect("two bytes"));
        if len < 16 || at + len > read {
            break;
        }
        if kind == NLMSG_ERROR && len >= 20 {
            let code = i32::from_ne_bytes(reply[at + 16..at + 20].try_into().expect("four bytes"));
            return match -code {
                0 | libc::EEXIST => Ok(()),
                error => Err(std::io::Error::from_raw_os_error(error).to_string()),
            };
        }
        at += (len + 3) & !3;
    }
    Err("the kernel answered no result".to_string())
}

/// One `rtattr`: its length, its kind, its bytes, padded to a four-byte boundary.
fn push_attribute(message: &mut Vec<u8>, kind: u16, data: &[u8]) {
    message.extend((4 + data.len() as u16).to_ne_bytes());
    message.extend(kind.to_ne_bytes());
    message.extend_from_slice(data);
    while !message.len().is_multiple_of(4) {
        message.push(0);
    }
}

/// A bridge half, stopped when the spawn ends.
pub(super) struct Half(Child);

impl Drop for Half {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The bridge's outer half: `socket` relays to the proxy's loopback port. Returns once the socket is there.
pub(super) fn outer_bridge(socat: &str, socket: &str, port: u16) -> Result<Half, String> {
    let mut half = quiet(socat);
    half.args([
        format!("UNIX-LISTEN:{socket},fork"),
        format!("TCP4:127.0.0.1:{port}"),
    ]);
    dies_with_us(&mut half);
    let mut half = Half(
        half.spawn()
            .map_err(|error| format!("{socat} didn't start: {error}"))?,
    );
    wait_for(
        &mut half,
        || fs::symlink_metadata(socket).is_ok(),
        "the bridge's socket file",
    )?;
    Ok(half)
}

/// The bridge's inner half: the box's `127.0.0.1:port` relays to the socket file. It outlives this process,
/// which becomes the command, and dies with the box.
pub(super) fn inner_bridge(bridge: &Bridge) -> Result<(), String> {
    // The plan names no program: `socat` comes from a fixed system folder, so a rewritten plan can't name one
    // of its own to run here, before Landlock and the filter.
    let socat = find("socat")?;
    let mut half = quiet(&socat);
    half.args([
        format!("TCP4-LISTEN:{},bind=127.0.0.1,reuseaddr,fork", bridge.port),
        format!("UNIX-CONNECT:{}", bridge.socket),
    ]);
    let mut half = half
        .spawn()
        .map_err(|error| format!("{socat} didn't start: {error}"))?;
    let up =
        || fs::read_to_string("/proc/net/tcp").is_ok_and(|table| listening(&table, bridge.port));
    let (start, mut pauses) = (Instant::now(), [1, 2].into_iter()); // 1 ms, 2, then 5 each
    loop {
        if up() {
            return Ok(());
        }
        if let Ok(Some(status)) = half.try_wait() {
            return Err(format!("the bridge's inner half exited: {status}"));
        }
        if start.elapsed() > BRIDGE_WAIT {
            let _ = half.kill();
            return Err("the bridge's inner half didn't listen in time".to_string());
        }
        std::thread::sleep(Duration::from_millis(pauses.next().unwrap_or(5)));
    }
}

fn quiet(program: &str) -> Command {
    let mut command = Command::new(program);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

/// Waits until `ready`, while `half` runs.
fn wait_for(half: &mut Half, ready: impl Fn() -> bool, what: &str) -> Result<(), String> {
    let start = Instant::now();
    while !ready() {
        if let Ok(Some(status)) = half.0.try_wait() {
            return Err(format!("{what} never came: the bridge exited, {status}"));
        }
        if start.elapsed() > BRIDGE_WAIT {
            return Err(format!("{what} didn't come in time"));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

/// A shell's exit code for `status`: its code, or 128 and the signal that ended it.
pub(super) fn code(status: ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal))
        .unwrap_or(super::FAILED)
}
