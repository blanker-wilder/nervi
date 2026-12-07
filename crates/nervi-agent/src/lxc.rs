//! Where LXC keeps its containers on this computer, and how every `lxc-*` command is run: one answer for the container engine, the
//! workload list and the network code alike.
//!
//! LXC chooses its folder by the account it runs as: root uses `/var/lib/lxc`, an ordinary user `~/.local/share/lxc` (LXC's own default
//! for a user). The agent runs as `navy-agent`, so those are different folders; a command that does not say which one it means looks in
//! the other one and answers "no such container" for a container that is right there. Every command therefore carries `-P <folder>`, and
//! `NERVI_LXC_DIR` picks the folder outright (a test or an unusual install).

use crate::workloads::Runner;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// LXC's folder for root, and the fallback when no home folder is known.
pub const DEFAULT_DIR: &str = "/var/lib/lxc";
/// The folder LXC gives an ordinary user, under that user's home.
const USER_DIR: &str = ".local/share/lxc";

/// The folder from what is set: `NERVI_LXC_DIR` when it is not empty, else root's `/var/lib/lxc`, else `$HOME/.local/share/lxc`, else
/// `/var/lib/lxc` when there is no home either.
pub fn dir_for(euid: u32, home: Option<&str>, set: Option<&str>) -> PathBuf {
    if let Some(dir) = set.filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    if euid == 0 {
        return PathBuf::from(DEFAULT_DIR);
    }
    match home.filter(|h| !h.is_empty()) {
        Some(home) => PathBuf::from(home).join(USER_DIR),
        None => PathBuf::from(DEFAULT_DIR),
    }
}

/// This machine's LXC folder, for the account the agent runs as.
pub fn dir() -> PathBuf {
    let home = std::env::var("HOME").ok().filter(|h| !h.is_empty());
    let set = std::env::var("NERVI_LXC_DIR")
        .ok()
        .filter(|d| !d.is_empty());
    dir_for(unsafe { libc::geteuid() }, home.as_deref(), set.as_deref())
}

/// The `-P` and the folder every `lxc-*` command starts with, followed by its own arguments.
pub fn arguments(dir: &Path, rest: &[&str]) -> Vec<String> {
    let mut args = vec!["-P".to_string(), dir.to_string_lossy().into_owned()];
    args.extend(rest.iter().map(|a| (*a).to_string()));
    args
}

fn as_refs(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

/// Runs an `lxc-*` program in this folder with an argument list (never a shell).
pub fn run(
    runner: &dyn Runner,
    dir: &Path,
    program: &str,
    rest: &[&str],
) -> Result<String, String> {
    if let Some((lab, node, argv)) = helper_attach(program, rest)? {
        let answer = crate::disk_helper::attach(&lab, &node, &argv, None, 60)?;
        if answer.ok {
            return Ok(answer.out);
        }
        let why = if answer.err.trim().is_empty() {
            "it failed"
        } else {
            answer.err.trim()
        };
        return Err(why.chars().take(300).collect());
    }
    runner.run(program, &as_refs(&arguments(dir, rest)))
}

/// `run` with text on the program's standard input (never on its command line).
pub fn run_input(
    runner: &dyn Runner,
    dir: &Path,
    program: &str,
    rest: &[&str],
    input: &str,
) -> Result<String, String> {
    if let Some((lab, node, argv)) = helper_attach(program, rest)? {
        let answer = crate::disk_helper::attach(&lab, &node, &argv, Some(input), 60)?;
        if answer.ok {
            return Ok(answer.out);
        }
        let why = if answer.err.trim().is_empty() {
            "it failed"
        } else {
            answer.err.trim()
        };
        return Err(why.chars().take(300).collect());
    }
    runner.run_input(program, &as_refs(&arguments(dir, rest)), input)
}

/// `run` keeping what the program printed when it fails: (it succeeded, output).
pub fn capture(
    runner: &dyn Runner,
    dir: &Path,
    program: &str,
    rest: &[&str],
) -> Result<(bool, String), String> {
    if let Some((lab, node, argv)) = helper_attach(program, rest)? {
        let answer = crate::disk_helper::attach(&lab, &node, &argv, None, 60)?;
        return Ok((
            answer.ok,
            crate::workloads::both_outputs(answer.out, answer.err),
        ));
    }
    runner.capture(program, &as_refs(&arguments(dir, rest)))
}

/// `run` with a time limit of our own and text on standard input: (it succeeded, output).
pub fn run_limited(
    runner: &dyn Runner,
    dir: &Path,
    program: &str,
    rest: &[&str],
    input: Option<&str>,
    limit: Duration,
) -> Result<(bool, String), String> {
    if let Some((lab, node, argv)) = helper_attach(program, rest)? {
        let answer = crate::disk_helper::attach(
            &lab,
            &node,
            &argv,
            input,
            limit.as_secs().clamp(1, 120) as u32,
        )?;
        return Ok((
            answer.ok,
            crate::workloads::both_outputs(answer.out, answer.err),
        ));
    }
    runner.run_limited(program, &as_refs(&arguments(dir, rest)), input, limit)
}

/// When the root helper is installed, an `lxc-attach` goes through it: an unprivileged agent cannot enter a container that sits inside
/// a lab's CPU slice (the payload has a child cgroup). Returns the lab, the node and the command after `--`; `None` for any other program
/// or when the helper is not there (an older install), so the plain runner is used.
fn helper_attach(
    program: &str,
    rest: &[&str],
) -> Result<Option<(String, String, Vec<String>)>, String> {
    if program != "lxc-attach" || !crate::disk_helper::available() {
        return Ok(None);
    }
    let Some(sep) = rest.iter().position(|a| *a == "--") else {
        return Ok(None);
    };
    let name = rest
        .windows(2)
        .find(|w| w[0] == "-n")
        .map(|w| w[1])
        .ok_or_else(|| "an attach request has no container".to_string())?;
    let Some(rest_name) = name.strip_prefix("nervi-l") else {
        return Ok(None);
    };
    let Some((lab, node)) = rest_name.split_once("-n") else {
        return Ok(None);
    };
    let argv: Vec<String> = rest[sep + 1..].iter().map(|a| (*a).to_string()).collect();
    if argv.is_empty() {
        return Ok(None);
    }
    // the prefix ate the lab's `l` and the node's `n`: put them back
    Ok(Some((format!("l{lab}"), format!("n{node}"), argv)))
}

/// The account this process runs as, from `/etc/passwd`, or `None` when it is not there (`nss` knows more than that file, so this is
/// only for a diagnostic; the number is the truth).
pub fn user_name(euid: u32, passwd: &str) -> Option<String> {
    passwd.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 3 || fields[2].parse::<u32>().ok()? != euid {
            return None;
        }
        Some(fields[0].to_string())
    })
}

/// The id ranges `/etc/subuid` (or `/etc/subgid`) gives one account, as `start-count` each.
pub fn subid_ranges(text: &str, user: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.trim().split(':').collect();
            if fields.len() != 3 || fields[0] != user {
                return None;
            }
            let start: u32 = fields[1].parse().ok()?;
            let count: u32 = fields[2].parse().ok()?;
            Some(format!(
                "{start}-{}",
                start.saturating_add(count).saturating_sub(1)
            ))
        })
        .collect()
}

/// The line `/etc/lxc/lxc-usernet` has for one account (LXC needs one before an unprivileged user may make a network device), if any.
pub fn usernet_line(text: &str, user: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|line| {
            !line.is_empty()
                && !line.starts_with('#')
                && line.split_whitespace().next() == Some(user)
        })
        .map(String::from)
}

/// The last `max` bytes of `text`, on a character boundary (what a log may hold).
pub fn tail(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut start = text.len() - max;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_folder_follows_the_account_or_the_override() {
        assert_eq!(
            dir_for(0, Some("/home/navy-agent"), None),
            PathBuf::from("/var/lib/lxc"),
            "root uses LXC's system folder"
        );
        assert_eq!(
            dir_for(1001, Some("/home/navy-agent"), None),
            PathBuf::from("/home/navy-agent/.local/share/lxc"),
            "an ordinary user uses LXC's own per-user folder"
        );
        assert_eq!(
            dir_for(1001, None, None),
            PathBuf::from("/var/lib/lxc"),
            "with no home there is nothing better to guess"
        );
        assert_eq!(dir_for(1001, Some(""), None), PathBuf::from("/var/lib/lxc"));
        assert_eq!(
            dir_for(1001, Some("/home/x"), Some("/srv/lxc")),
            PathBuf::from("/srv/lxc"),
            "the override wins, even for root"
        );
        assert_eq!(
            dir_for(0, None, Some("/srv/lxc")),
            PathBuf::from("/srv/lxc")
        );
        assert_eq!(
            dir_for(1001, Some("/home/x"), Some("")),
            PathBuf::from("/home/x/.local/share/lxc"),
            "an empty override is not an override"
        );
    }

    #[test]
    fn every_command_starts_with_the_folder() {
        assert_eq!(
            arguments(Path::new("/srv/lxc"), &["-n", "nervi-lab1-c1", "-s", "-H"]),
            ["-P", "/srv/lxc", "-n", "nervi-lab1-c1", "-s", "-H"]
        );
        assert_eq!(
            arguments(Path::new("/srv/lxc"), &[]),
            ["-P", "/srv/lxc"],
            "even a listing says where to look"
        );
    }

    #[test]
    fn the_account_is_found_by_its_number() {
        let passwd = "root:x:0:0:root:/root:/bin/sh\nnavy-agent:x:998:998::/home/navy-agent:/usr/sbin/nologin\n";
        assert_eq!(user_name(998, passwd).as_deref(), Some("navy-agent"));
        assert_eq!(user_name(0, passwd).as_deref(), Some("root"));
        assert_eq!(user_name(4242, passwd), None);
        assert_eq!(user_name(998, "garbage\n:x:notanumber\n"), None);
    }

    #[test]
    fn only_this_accounts_id_ranges_are_read() {
        let text = "navy-agent:100000:65536\nroot:200000:65536\nnavy-agent:300000:1000\n";
        assert_eq!(
            subid_ranges(text, "navy-agent"),
            ["100000-165535", "300000-300999"]
        );
        assert!(subid_ranges(text, "nobody").is_empty());
        assert!(subid_ranges("navy-agent:x:y\n", "navy-agent").is_empty());
    }

    #[test]
    fn the_usernet_line_is_the_last_ones_first_word() {
        let text =
            "# account type bridge ports\nroot veth lxcbr0 10\n  navy-agent   veth   lxcbr0   4\n";
        assert_eq!(
            usernet_line(text, "navy-agent").as_deref(),
            Some("navy-agent   veth   lxcbr0   4")
        );
        assert_eq!(usernet_line(text, "nobody"), None);
        assert_eq!(
            usernet_line("# navy-agent veth lxcbr0 10\n", "navy-agent"),
            None,
            "a comment is not a line"
        );
    }

    #[test]
    fn a_tail_keeps_the_end_and_whole_characters() {
        assert_eq!(tail("hello", 10), "hello");
        assert_eq!(tail("hello", 2), "lo");
        assert_eq!(tail("héllo", 2), "lo");
        assert_eq!(tail("héllo", 5), "éllo", "never half a character");
        assert_eq!(tail("", 4), "");
    }
}
