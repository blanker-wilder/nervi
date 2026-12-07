//! Native Cisco IOU NETIO bridge (PROMPT.md item 77).
//!
//! IOU/IOL images do not speak Ethernet themselves: they send the frame of each interface, inside an eight-byte header, to a helper on
//! loopback (UDP `49000 + app_id`, or the datagram socket `/tmp/netio<uid>/<app_id>`). GNS3 did that with `iouyap`, EVE-NG ships its own copy.
//! This module is Nervi's own bridge, in Rust, with no GNS3, UBridge or EVE-NG program needed:
//!
//! * every port of the device is a Linux tap the agent already made and plugged into the lab's bridges (`net::port_dev`);
//! * a frame the IOU image sends for port N is written to tap N;
//! * a frame received on tap N is sent back to the image with port N in the header.
//!
//! Header (eight bytes, big-endian for the two ids):
//!
//! | 0-1 destination id | 2-3 source id | 4 destination port | 5 source port | 6 type (1 = data) | 7 channel |
//!
//! The port byte packs the adapter and the port the way IOU does it: the low four bits are the bay, the high four bits the unit. For the
//! Ethernet adapters Nervi offers (adapter number, port within the adapter) that byte is simply `adapter * 4 + port`, which is the number
//! the agent uses when it makes the taps.
//!
//! The bridge listens on both transports and learns which one the image uses from the first packet it receives; until then it sends on both.
//! It is a separate process (the `iou-bridge` subcommand), so an agent restart never stops a running router.

use std::ffi::CString;
use std::fs;
use std::net::UdpSocket;
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::thread;

/// The lowest port IOU sends to; the image's own id is added to it.
pub const BASE_PORT: u16 = 49000;
/// The id the helper answers with (the IOU convention: 512 above the device).
const BRIDGE_OFFSET: u16 = 512;
/// The eight-byte IOU header.
pub const HEADER_LEN: usize = 8;
/// The largest frame IOU sends.
pub const MAX_FRAME: usize = 0x1000;
const TYPE_DATA: u8 = 1;
const MODE_BOTH: u8 = 0;
const MODE_UDP: u8 = 1;
const MODE_UNIX: u8 = 2;

/// One port of the device: the number IOU puts in the header, and the tap that carries it.
#[derive(Clone, Debug)]
pub struct BridgePort {
    pub index: u32,
    pub tap: String,
}

/// The header an IOU image expects on a frame that came in on `port`.
pub fn header(app_id: u32, port: u8) -> [u8; HEADER_LEN] {
    let mut head = [0u8; HEADER_LEN];
    head[0..2].copy_from_slice(&(app_id as u16).to_be_bytes());
    head[2..4].copy_from_slice(&((app_id as u16).wrapping_add(BRIDGE_OFFSET)).to_be_bytes());
    head[4] = port;
    head[5] = port;
    head[6] = TYPE_DATA;
    head[7] = 0;
    head
}

/// The port byte of an interface (adapter, port within the adapter), as IOU numbers it.
pub fn port_byte(adapter: u32, port: u32) -> u8 {
    ((adapter & 0x0F) * 4 + (port & 0x03)) as u8
}

/// The address the image listens on for its own id (UDP loopback).
pub fn udp_address(app_id: u32) -> String {
    format!("127.0.0.1:{}", BASE_PORT as u32 + app_id)
}

/// The datagram socket path the image uses, by the convention every IOU build shares.
pub fn unix_path(app_id: u32) -> PathBuf {
    PathBuf::from(format!("/tmp/netio{}/{app_id}", unsafe { libc::getuid() }))
}

/// Parses `--port INDEX=TAP` arguments. Anything else is refused.
pub fn ports_from_args(args: &[String]) -> Result<Vec<BridgePort>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--port" {
            let value = args.get(i + 1).ok_or("--port needs INDEX=TAP")?;
            let (index, tap) = value
                .split_once('=')
                .ok_or_else(|| format!("{value} is not INDEX=TAP"))?;
            let index: u32 = index
                .parse()
                .map_err(|_| format!("{index} is not a port number"))?;
            if index > 255 || tap.is_empty() || tap.len() > 15 {
                return Err(format!("{value} is not a port this bridge can use"));
            }
            out.push(BridgePort {
                index,
                tap: tap.to_string(),
            });
            i += 2;
        } else {
            i += 1;
        }
    }
    if out.is_empty() {
        return Err("no ports given".into());
    }
    Ok(out)
}

fn option(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

/// The `iou-bridge` subcommand. Runs until the image closes its socket or the process is stopped.
pub fn run(args: &[String]) -> i32 {
    let app_id: u32 = match option(args, "--app-id").and_then(|v| v.parse().ok()) {
        Some(id) if id > 0 && id < 32768 => id,
        _ => {
            eprintln!("iou-bridge: --app-id is missing or not a number");
            return 2;
        }
    };
    let ports = match ports_from_args(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("iou-bridge: {e}");
            return 2;
        }
    };
    match serve(app_id, &ports) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("iou-bridge: {e}");
            1
        }
    }
}

/// Opens the tap of one port and returns a raw socket bound to it.
fn open_tap(name: &str) -> Result<RawFd, String> {
    let cname = CString::new(name).map_err(|_| "the tap name has a zero byte".to_string())?;
    unsafe {
        let index = libc::if_nametoindex(cname.as_ptr());
        if index == 0 {
            return Err(format!("{name} is not a network interface here"));
        }
        let fd = libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW,
            (libc::ETH_P_ALL as u16).to_be() as i32,
        );
        if fd < 0 {
            return Err(format!(
                "could not open a raw socket: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut addr: libc::sockaddr_ll = std::mem::zeroed();
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        addr.sll_ifindex = index as i32;
        if libc::bind(
            fd,
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as u32,
        ) < 0
        {
            let why = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(format!("could not bind to {name}: {why}"));
        }
        let mreq: libc::packet_mreq = libc::packet_mreq {
            mr_ifindex: index as i32,
            mr_type: libc::PACKET_MR_PROMISC as u16,
            mr_alen: 0,
            mr_address: [0; 8],
        };
        if libc::setsockopt(
            fd,
            libc::SOL_PACKET,
            libc::PACKET_ADD_MEMBERSHIP,
            &mreq as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::packet_mreq>() as u32,
        ) < 0
        {
            let why = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(format!("could not put {name} in promiscuous mode: {why}"));
        }
        Ok(fd)
    }
}

unsafe fn send_unix(fd: RawFd, path: &Path, frame: &[u8]) -> bool {
    let Ok(path) = CString::new(path.to_string_lossy().as_bytes()) else {
        return false;
    };
    let mut addr: libc::sockaddr_un = std::mem::zeroed();
    addr.sun_family = libc::AF_UNIX as u16;
    let bytes = path.as_bytes();
    if bytes.len() >= addr.sun_path.len() {
        return false;
    }
    for (slot, byte) in addr.sun_path.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    libc::sendto(
        fd,
        frame.as_ptr() as *const libc::c_void,
        frame.len(),
        0,
        &addr as *const _ as *const libc::sockaddr,
        std::mem::size_of::<libc::sockaddr_un>() as u32,
    ) == frame.len() as isize
}

fn serve(app_id: u32, ports: &[BridgePort]) -> Result<(), String> {
    let udp = UdpSocket::bind(("0.0.0.0", BASE_PORT + app_id as u16))
        .map_err(|e| format!("could not listen on UDP {}: {e}", BASE_PORT + app_id as u16))?;
    udp.set_nonblocking(true).map_err(|e| e.to_string())?;
    let mode = Arc::new(AtomicU8::new(MODE_BOTH));
    let path = unix_path(app_id);
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let unix = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0) };
    if unix < 0 {
        return Err(format!(
            "could not make the unix socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    unsafe {
        let Ok(name) = CString::new(path.to_string_lossy().as_bytes()) else {
            return Err("the socket path is not valid".into());
        };
        let mut addr: libc::sockaddr_un = std::mem::zeroed();
        addr.sun_family = libc::AF_UNIX as u16;
        if name.as_bytes().len() >= addr.sun_path.len() {
            return Err("the socket path is too long".into());
        }
        for (slot, byte) in addr.sun_path.iter_mut().zip(name.as_bytes()) {
            *slot = *byte as libc::c_char;
        }
        let _ = libc::unlink(name.as_ptr());
        if libc::bind(
            unix,
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_un>() as u32,
        ) < 0
        {
            return Err(format!(
                "could not listen on {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
    }
    eprintln!(
        "iou-bridge: device {app_id}, {} ports, UDP {} and {}",
        ports.len(),
        udp_address(app_id),
        path.display()
    );

    // one thread per tap: frames from the lab to the image
    for port in ports {
        let fd = open_tap(&port.tap)?;
        let udp_clone = udp.try_clone().map_err(|e| e.to_string())?;
        let dest = udp_address(app_id);
        let unix_fd = unix;
        let path = path.clone();
        let mode = mode.clone();
        let index = port.index as u8;
        let tap = port.tap.clone();
        thread::spawn(move || {
            let mut frame = vec![0u8; MAX_FRAME + HEADER_LEN];
            loop {
                let n = unsafe {
                    libc::recv(fd, frame.as_mut_ptr() as *mut libc::c_void, MAX_FRAME, 0)
                };
                if n <= 0 {
                    eprintln!("iou-bridge: {tap} closed");
                    break;
                }
                let n = n as usize;
                let head = header(app_id, index);
                frame[..HEADER_LEN].copy_from_slice(&head);
                let packet = &frame[..HEADER_LEN + n];
                let which = mode.load(Ordering::Relaxed);
                if which != MODE_UNIX {
                    let _ = udp_clone.send_to(packet, &dest);
                }
                if which != MODE_UDP {
                    let _ = unsafe { send_unix(unix_fd, &path, packet) };
                }
            }
            unsafe { libc::close(fd) };
        });
    }

    // the image's own socket(s): frames from the image to the taps
    let taps: Vec<(u8, RawFd)> = ports
        .iter()
        .map(|p| {
            let fd = open_tap(&p.tap)?;
            Ok((p.index as u8, fd))
        })
        .collect::<Result<_, String>>()?;
    let by_index: std::collections::HashMap<u8, RawFd> = taps.into_iter().collect();
    let mut frame = [0u8; MAX_FRAME + HEADER_LEN];
    loop {
        let mut fds = [
            libc::pollfd {
                fd: udp.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: unix,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, 1000) };
        if ready < 0 {
            let why = std::io::Error::last_os_error();
            if why.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(format!("poll failed: {why}"));
        }
        if ready == 0 {
            continue;
        }
        for (which, fd) in [(MODE_UDP, fds[0].fd), (MODE_UNIX, fds[1].fd)] {
            if fds[if which == MODE_UDP { 0 } else { 1 }].revents & libc::POLLIN == 0 {
                continue;
            }
            let n = unsafe {
                libc::recv(
                    fd,
                    frame.as_mut_ptr() as *mut libc::c_void,
                    MAX_FRAME + HEADER_LEN,
                    0,
                )
            };
            if n <= 0 {
                continue;
            }
            mode.store(which, Ordering::Relaxed);
            let n = n as usize;
            if n <= HEADER_LEN {
                continue;
            }
            let port = frame[4];
            if let Some(tap) = by_index.get(&port) {
                unsafe {
                    libc::send(
                        *tap,
                        frame[HEADER_LEN..n].as_ptr() as *const libc::c_void,
                        n - HEADER_LEN,
                        0,
                    );
                }
            }
        }
    }
}

/// A short, plain-words check of an IOU image before it is started: it must be an ELF program for Intel or AMD, little-endian.
/// The interpreter an ELF asks for (`PT_INTERP`), if it is dynamically linked.
pub fn interpreter(head: &[u8]) -> Option<String> {
    let class = *head.get(4)?;
    let little = *head.get(5)? == 1;
    let read = |at: usize, width: usize| -> Option<u64> {
        let bytes = head.get(at..at + width)?;
        Some(match (little, width) {
            (true, 2) => u16::from_le_bytes(bytes.try_into().ok()?) as u64,
            (false, 2) => u16::from_be_bytes(bytes.try_into().ok()?) as u64,
            (true, 4) => u32::from_le_bytes(bytes.try_into().ok()?) as u64,
            (false, 4) => u32::from_be_bytes(bytes.try_into().ok()?) as u64,
            (true, 8) => u64::from_le_bytes(bytes.try_into().ok()?),
            (false, 8) => u64::from_be_bytes(bytes.try_into().ok()?),
            _ => return None,
        })
    };
    let (phoff, phentsize, phnum) = match class {
        1 => (read(28, 4)? as usize, read(42, 2)? as usize, read(44, 2)? as usize),
        2 => (read(32, 8)? as usize, read(54, 2)? as usize, read(56, 2)? as usize),
        _ => return None,
    };
    for index in 0..phnum.min(64) {
        let at = phoff.checked_add(index.checked_mul(phentsize)?)?;
        if read(at, 4)? == 3 {
            let offset = read(at + 4, if class == 1 { 4 } else { 8 })? as usize;
            let size = read(at + if class == 1 { 16 } else { 32 }, if class == 1 { 4 } else { 8 })? as usize;
            let text = head.get(offset..offset + size)?;
            let text = String::from_utf8_lossy(text);
            return Some(text.trim_end_matches('\0').to_string());
        }
    }
    None
}

pub fn check_image(path: &Path) -> Result<(), String> {
    use std::io::Read;
    let mut head = vec![0u8; 65_536];
    let mut file = fs::File::open(path).map_err(|e| format!("could not read the image: {e}"))?;
    let n = file
        .read(&mut head)
        .map_err(|e| format!("could not read the image: {e}"))?;
    head.truncate(n);
    match crate::images::elf_kind(&head) {
        Some((crate::images::Kind::Iol, _)) => {
            // These images are 32-bit and dynamically linked: without the 32-bit loader they exit with "No such file or directory",
            // which used to look like a device that simply stopped.
            if let Some(loader) = interpreter(&head) {
                if !Path::new(&loader).exists() {
                    return Err(format!(
                        "this IOU image is 32-bit and needs the 32-bit C library on this computer: \
                         install libc6:i386 (missing {loader})"
                    ));
                }
            }
            Ok(())
        }
        _ => Err(format!(
            "{} is not a Cisco IOU image: {}",
            path.display(),
            crate::images::what_it_seems(&head)
        )),
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn the_loader_an_elf_asks_for_is_read() {
        // ELF32 little-endian with one PT_INTERP program header
        let mut elf = vec![0u8; 0x54 + 18];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 1; // 32-bit
        elf[5] = 1; // little-endian
        elf[6] = 1;
        elf[28..32].copy_from_slice(&0x34u32.to_le_bytes()); // e_phoff
        elf[42..44].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize
        elf[44..46].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        elf[0x34..0x38].copy_from_slice(&3u32.to_le_bytes()); // p_type = PT_INTERP
        elf[0x38..0x3c].copy_from_slice(&0x54u32.to_le_bytes()); // p_offset
        elf[0x44..0x48].copy_from_slice(&18u32.to_le_bytes()); // p_filesz
        elf[0x54..].copy_from_slice(b"/lib/ld-linux.so.2");

        assert_eq!(interpreter(&elf).as_deref(), Some("/lib/ld-linux.so.2"));
        assert!(interpreter(b"\x7fELF").is_none());
        assert!(interpreter(b"not an elf at all").is_none());
    }
    use super::*;

    #[test]
    fn the_header_names_the_device_and_the_port() {
        let h = header(7, 5);
        assert_eq!(&h[0..2], &7u16.to_be_bytes());
        assert_eq!(&h[2..4], &519u16.to_be_bytes());
        assert_eq!(h[4], 5);
        assert_eq!(h[5], 5);
        assert_eq!(h[6], TYPE_DATA);
        assert_eq!(h[7], 0);
    }

    #[test]
    fn the_port_number_is_adapter_times_four_plus_port() {
        assert_eq!(port_byte(0, 0), 0);
        assert_eq!(port_byte(0, 3), 3);
        assert_eq!(port_byte(1, 0), 4);
        assert_eq!(port_byte(3, 2), 14);
    }

    #[test]
    fn the_socket_addresses_follow_the_iou_convention() {
        assert_eq!(udp_address(7), "127.0.0.1:49007");
        let path = unix_path(7);
        assert_eq!(path.file_name().unwrap(), "7");
        assert!(path.parent().unwrap().to_string_lossy().contains("netio"));
    }

    #[test]
    fn ports_are_read_from_the_command_line() {
        let args = vec![
            "--port".to_string(),
            "0=tap0".to_string(),
            "--port".to_string(),
            "1=tap1".to_string(),
        ];
        let ports = ports_from_args(&args).unwrap();
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[1].tap, "tap1");
        assert!(ports_from_args(&["--port".into(), "x=tap".into()]).is_err());
        assert!(ports_from_args(&[]).is_err());
    }
}
