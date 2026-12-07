//! What the machine is and what it is doing, read from `/proc`, `/sys` and `/etc/os-release`: no command is run. The parsers take text, so
//! they are tested with sample files; the readers feed them the real ones.

use nervi_proto::rpc::{Facts, Sample};
use std::path::Path;
use std::time::Instant;

/// Busy and total CPU time, in clock ticks, summed over all CPUs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuTimes {
    pub busy: u64,
    pub total: u64,
}

/// The first line of `/proc/stat`: `cpu  user nice system idle iowait irq softirq steal guest guest_nice`. Idle is `idle + iowait`; the guest
/// columns are already inside user and nice, so they are not added again.
pub fn parse_cpu_stat(text: &str) -> Option<CpuTimes> {
    let line = text.lines().find(|l| l.starts_with("cpu "))?;
    let n: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .take(8)
        .map(|v| v.parse().ok())
        .collect::<Option<_>>()?;
    if n.len() < 4 {
        return None;
    }
    let total: u64 = n.iter().sum();
    let idle = n[3] + n.get(4).copied().unwrap_or(0);
    Some(CpuTimes {
        busy: total.saturating_sub(idle),
        total,
    })
}

/// Share of the time the CPUs were busy between two readings, 0 to 100.
pub fn cpu_percent(before: CpuTimes, now: CpuTimes) -> f64 {
    let total = now.total.saturating_sub(before.total);
    if total == 0 {
        return 0.0;
    }
    let busy = now.busy.saturating_sub(before.busy);
    (busy as f64 / total as f64 * 100.0).clamp(0.0, 100.0)
}

/// `(MemTotal, MemAvailable)` of `/proc/meminfo`, in bytes. "Used" is the difference: what programs hold, without the cache that can be given back.
pub fn parse_meminfo(text: &str) -> Option<(u64, u64)> {
    let kb = |key: &str| -> Option<u64> {
        let line = text.lines().find(|l| l.starts_with(key))?;
        line.split_whitespace()
            .nth(1)?
            .parse::<u64>()
            .ok()
            .map(|v| v * 1024)
    };
    Some((kb("MemTotal:")?, kb("MemAvailable:")?))
}

/// The three load averages of `/proc/loadavg`.
pub fn parse_loadavg(text: &str) -> Option<(f64, f64, f64)> {
    let mut parts = text.split_whitespace();
    Some((
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    ))
}

/// Seconds since boot, from `/proc/uptime`.
pub fn parse_uptime(text: &str) -> Option<u64> {
    text.split_whitespace()
        .next()?
        .parse::<f64>()
        .ok()
        .map(|s| s as u64)
}

/// Sectors read and written (512 bytes each) by the whole disks in `/proc/diskstats` that `is_disk` accepts. Partitions are left out because
/// their whole disk already counts them.
pub fn parse_diskstats(text: &str, is_disk: impl Fn(&str) -> bool) -> (u64, u64) {
    text.lines().fold((0, 0), |(read, written), line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        // major minor name reads-completed reads-merged sectors-read ms writes-completed writes-merged sectors-written ...
        if f.len() < 10 || !is_disk(f[2]) {
            return (read, written);
        }
        (
            read + f[5].parse().unwrap_or(0),
            written + f[9].parse().unwrap_or(0),
        )
    })
}

/// Bytes received and sent by the interfaces in `/proc/net/dev` that `is_uplink` accepts.
pub fn parse_net_dev(text: &str, is_uplink: impl Fn(&str) -> bool) -> (u64, u64) {
    text.lines()
        .filter_map(|line| line.split_once(':'))
        .fold((0, 0), |(rx, tx), (name, rest)| {
            let f: Vec<&str> = rest.split_whitespace().collect();
            if f.len() < 9 || !is_uplink(name.trim()) {
                return (rx, tx);
            }
            (
                rx + f[0].parse().unwrap_or(0),
                tx + f[8].parse().unwrap_or(0),
            )
        })
}

/// The first value of `key` in a `/proc/cpuinfo`-style file, and how many `processor` entries it has.
pub fn parse_cpuinfo(text: &str) -> (String, u32) {
    let cores = text.lines().filter(|l| l.starts_with("processor")).count() as u32;
    let model = ["model name", "Model", "Hardware", "Processor"]
        .iter()
        .find_map(|key| {
            text.lines()
                .find(|l| l.starts_with(key) && l[key.len()..].trim_start().starts_with(':'))
        })
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim().to_string())
        .unwrap_or_default();
    (model, cores)
}

/// `PRETTY_NAME` of an os-release file.
pub fn parse_os_release(text: &str) -> String {
    text.lines()
        .find_map(|l| l.strip_prefix("PRETTY_NAME="))
        .map(|v| v.trim().trim_matches('"').to_string())
        .unwrap_or_default()
}

/// A whole disk that is a real device (it has a `device` entry in `/sys/block`): not a loop device, a RAM disk, a device-mapper or md volume
/// (their data is already counted on the disks below them), and not a partition.
pub fn is_physical_disk(name: &str) -> bool {
    !name.contains('/') && Path::new("/sys/block").join(name).join("device").exists()
}

/// A network interface that is a real card (it has a `device` entry in `/sys/class/net`): not `lo`, a bridge, a veth, a tap or a tunnel.
pub fn is_uplink(name: &str) -> bool {
    !name.contains('/')
        && Path::new("/sys/class/net")
            .join(name)
            .join("device")
            .exists()
}

/// Size and use of the filesystem holding `path`, in bytes: `(used, total)`.
pub fn disk_space(path: &Path) -> Option<(u64, u64)> {
    let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).ok()?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `c_path` is a valid NUL-terminated string and `stat` is a writable `statvfs`; the result is read only when the call succeeds.
    let ok = unsafe { libc::statvfs(c_path.as_ptr(), stat.as_mut_ptr()) } == 0;
    if !ok {
        return None;
    }
    // SAFETY: statvfs returned 0, so it filled `stat`.
    let stat = unsafe { stat.assume_init() };
    // the field types are narrower on some targets (32-bit ARM), so the casts stay
    #[allow(clippy::unnecessary_cast)]
    let (unit, blocks, bfree) = (
        stat.f_frsize as u64,
        stat.f_blocks as u64,
        stat.f_bfree as u64,
    );
    let total = blocks * unit;
    let free = bfree * unit;
    Some((total.saturating_sub(free), total))
}

/// Where the labs and images live; the disk figure is about the filesystem holding it (the first that exists of these).
const DATA_DIRS: [&str; 3] = ["/var/lib/nervi", "/var/lib", "/"];

fn data_disk_space() -> (u64, u64) {
    DATA_DIRS
        .iter()
        .find(|p| Path::new(p).exists())
        .and_then(|p| disk_space(Path::new(p)))
        .unwrap_or((0, 0))
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// What the machine is.
pub fn read_facts(hostname: String) -> Facts {
    let (cpu_model, cpu_cores) = parse_cpuinfo(&read("/proc/cpuinfo"));
    let mem_total = parse_meminfo(&read("/proc/meminfo")).map_or(0, |(total, _)| total);
    let cut = |s: String, n: usize| s.chars().take(n).collect::<String>();
    Facts {
        os: cut(parse_os_release(&read("/etc/os-release")), 80),
        kernel: cut(read("/proc/sys/kernel/osrelease").trim().to_string(), 80),
        arch: std::env::consts::ARCH.to_string(),
        cpu_model: cut(cpu_model, 120),
        cpu_cores,
        mem_total,
        disk_total: data_disk_space().1,
        hostname: cut(hostname, 80),
        uptime_secs: parse_uptime(&read("/proc/uptime")).unwrap_or(0),
    }
}

/// The counters the rates are made from, read at one moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counters {
    pub cpu: CpuTimes,
    pub sectors_read: u64,
    pub sectors_written: u64,
    pub net_rx: u64,
    pub net_tx: u64,
}

pub fn read_counters() -> Option<Counters> {
    let cpu = parse_cpu_stat(&read("/proc/stat"))?;
    let (sectors_read, sectors_written) =
        parse_diskstats(&read("/proc/diskstats"), is_physical_disk);
    let (net_rx, net_tx) = parse_net_dev(&read("/proc/net/dev"), is_uplink);
    Some(Counters {
        cpu,
        sectors_read,
        sectors_written,
        net_rx,
        net_tx,
    })
}

/// A per-second rate between two counter values; a counter that went backwards (wrap, reset, a card that vanished) counts as zero.
pub fn rate(before: u64, now: u64, seconds: f64) -> u64 {
    if seconds <= 0.0 {
        return 0;
    }
    (now.saturating_sub(before) as f64 / seconds).round() as u64
}

/// Takes readings and turns the difference between two of them into a [`Sample`].
pub struct Sampler {
    before: Option<(Counters, Instant)>,
}

impl Sampler {
    /// Starts from a first reading, so the first sample already has rates.
    pub fn new() -> Self {
        Self {
            before: read_counters().map(|c| (c, Instant::now())),
        }
    }

    pub fn sample(&mut self) -> Option<Sample> {
        let now = (read_counters()?, Instant::now());
        let (mem_total, mem_available) = parse_meminfo(&read("/proc/meminfo"))?;
        let (load1, load5, load15) = parse_loadavg(&read("/proc/loadavg"))?;
        let (disk_used, disk_total) = data_disk_space();
        let mut sample = Sample {
            mem_used: mem_total.saturating_sub(mem_available),
            mem_total,
            disk_used,
            disk_total,
            load1,
            load5,
            load15,
            uptime_secs: parse_uptime(&read("/proc/uptime")).unwrap_or(0),
            ..Sample::default()
        };
        if let Some((before, at)) = self.before {
            let seconds = now.1.duration_since(at).as_secs_f64();
            sample.cpu_pct = cpu_percent(before.cpu, now.0.cpu);
            sample.disk_read_bps = rate(before.sectors_read, now.0.sectors_read, seconds) * 512;
            sample.disk_write_bps =
                rate(before.sectors_written, now.0.sectors_written, seconds) * 512;
            sample.net_rx_bps = rate(before.net_rx, now.0.net_rx, seconds);
            sample.net_tx_bps = rate(before.net_tx, now.0.net_tx, seconds);
        }
        self.before = Some(now);
        Some(sample)
    }
}

impl Default for Sampler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAT: &str = "cpu  4705 150 1120 16250 520 30 45 10 0 0\ncpu0 2400 70 560 8100 260 15 20 5 0 0\nintr 12345\n";

    #[test]
    fn cpu_stat_gives_busy_and_total() {
        // total = 4705+150+1120+16250+520+30+45+10 = 22830; idle = 16250+520 = 16770
        assert_eq!(
            parse_cpu_stat(STAT),
            Some(CpuTimes {
                busy: 6060,
                total: 22830
            })
        );
        assert_eq!(parse_cpu_stat("intr 1\n"), None);
        assert_eq!(parse_cpu_stat("cpu  1 2\n"), None);
    }

    #[test]
    fn cpu_percent_is_the_busy_share_of_the_difference() {
        let a = CpuTimes {
            busy: 1000,
            total: 4000,
        };
        let b = CpuTimes {
            busy: 1250,
            total: 4500,
        };
        assert_eq!(cpu_percent(a, b), 50.0);
        assert_eq!(cpu_percent(a, a), 0.0, "no time passed");
        assert_eq!(cpu_percent(b, a), 0.0, "counters that went backwards");
        assert_eq!(
            cpu_percent(
                a,
                CpuTimes {
                    busy: 9000,
                    total: 4100
                }
            ),
            100.0,
            "never over 100"
        );
    }

    #[test]
    fn meminfo_uses_available_not_free() {
        let text = "MemTotal:       16000000 kB\nMemFree:         1000000 kB\nMemAvailable:   12000000 kB\nBuffers: 1 kB\n";
        assert_eq!(
            parse_meminfo(text),
            Some((16_000_000 * 1024, 12_000_000 * 1024))
        );
        assert_eq!(parse_meminfo("MemTotal: 1 kB\n"), None);
    }

    #[test]
    fn loadavg_and_uptime() {
        assert_eq!(
            parse_loadavg("0.52 0.40 0.31 2/345 6789\n"),
            Some((0.52, 0.40, 0.31))
        );
        assert_eq!(parse_loadavg("garbage"), None);
        assert_eq!(parse_uptime("12345.67 99999.99\n"), Some(12345));
    }

    #[test]
    fn diskstats_add_up_only_the_accepted_whole_disks() {
        let text = "   8       0 sda 100 0 2000 5 50 0 1000 3 0 0 0\n   8       1 sda1 90 0 1800 4 40 0 900 2 0 0 0\n   7       0 loop0 5 0 40 0 0 0 0 0 0 0 0\n 259       0 nvme0n1 10 0 300 1 20 0 400 1 0 0 0\n";
        let (r, w) = parse_diskstats(text, |n| n == "sda" || n == "nvme0n1");
        assert_eq!((r, w), (2300, 1400));
        assert_eq!(parse_diskstats(text, |_| false), (0, 0));
        assert_eq!(parse_diskstats("short line\n", |_| true), (0, 0));
    }

    #[test]
    fn net_dev_adds_up_only_the_accepted_interfaces() {
        let text = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n  eth0: 5000 50 0 0 0 0 0 0 3000 30 0 0 0 0 0 0\n virbr0: 700 7 0 0 0 0 0 0 600 6 0 0 0 0 0 0\n";
        assert_eq!(parse_net_dev(text, |n| n == "eth0"), (5000, 3000));
        assert_eq!(parse_net_dev(text, |n| n != "lo"), (5700, 3600));
    }

    #[test]
    fn rates_are_per_second_and_never_negative() {
        assert_eq!(rate(1000, 4000, 15.0), 200);
        assert_eq!(rate(4000, 1000, 15.0), 0);
        assert_eq!(rate(0, 100, 0.0), 0);
    }

    #[test]
    fn cpuinfo_gives_the_model_and_the_core_count() {
        let x86 = "processor\t: 0\nmodel name\t: Intel(R) Core(TM) i7-3720QM CPU @ 2.60GHz\nprocessor\t: 1\nmodel name\t: Intel(R) Core(TM) i7-3720QM CPU @ 2.60GHz\n";
        assert_eq!(
            parse_cpuinfo(x86),
            ("Intel(R) Core(TM) i7-3720QM CPU @ 2.60GHz".to_string(), 2)
        );
        let pi = "processor\t: 0\nprocessor\t: 1\nprocessor\t: 2\nprocessor\t: 3\nHardware\t: BCM2711\nModel\t\t: Raspberry Pi 4 Model B Rev 1.4\n";
        assert_eq!(
            parse_cpuinfo(pi),
            ("Raspberry Pi 4 Model B Rev 1.4".to_string(), 4)
        );
        assert_eq!(parse_cpuinfo(""), (String::new(), 0));
    }

    #[test]
    fn os_release_gives_the_pretty_name() {
        assert_eq!(parse_os_release("NAME=\"Debian GNU/Linux\"\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\n"), "Debian GNU/Linux 13 (trixie)");
        assert_eq!(parse_os_release("ID=x\n"), "");
    }

    #[test]
    fn real_readings_are_sane_on_this_machine() {
        let facts = read_facts("test".into());
        assert!(
            facts.mem_total > 0 && facts.disk_total > 0 && facts.cpu_cores > 0,
            "{facts:?}"
        );
        let mut sampler = Sampler::new();
        let sample = sampler.sample().expect("a sample");
        assert!(sample.mem_used <= sample.mem_total && sample.disk_used <= sample.disk_total);
        assert!((0.0..=100.0).contains(&sample.cpu_pct) && sample.load1 >= 0.0);
        assert!(disk_space(Path::new("/definitely/not/here")).is_none());
        assert!(
            !is_physical_disk("../etc") && !is_uplink("a/b"),
            "names never walk out of /sys"
        );
        assert!(!is_uplink("lo"));
    }
}
