//! The configuration export and import against fake consoles: a unix socket that answers like an IOS router or a Junos device.

use nervi_agent::console::Consoles;
use nervi_agent::devconfig;
use serde_json::json;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::sync::mpsc;

struct Dir(std::path::PathBuf);
impl Dir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("nervi-devconfig-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Dir(p)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A Cisco device's folder under NERVI_LABS_DIR, with a process that is alive (this test) when it is "running".
fn cisco_device(dir: &Dir, lab: &str, node: &str, running: bool) -> std::path::PathBuf {
    let device = dir.path().join("labs").join(lab).join(node);
    std::fs::create_dir_all(&device).unwrap();
    std::fs::write(
        device.join("node.json"),
        r#"{"kind":"cisco","runtime":"dynamips"}"#,
    )
    .unwrap();
    if running {
        std::fs::write(
            device.join("run.json"),
            format!(r#"{{"pid":{}}}"#, std::process::id()),
        )
        .unwrap();
    }
    std::env::set_var("NERVI_LABS_DIR", dir.path().join("labs"));
    device
}

type Typed = Arc<Mutex<Vec<String>>>;

/// A fake device: `answer(line)` is what it prints after each line it is given (the prompt included).
async fn fake(
    dir: &std::path::Path,
    lab: &str,
    node: &str,
    banner: &'static str,
    answer: impl Fn(&str) -> Option<String> + Send + 'static,
) -> Typed {
    std::fs::create_dir_all(dir.join(lab)).unwrap();
    let listener = UnixListener::bind(dir.join(lab).join(format!("{node}.serial"))).unwrap();
    let typed: Typed = Arc::default();
    let seen = typed.clone();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.write_all(banner.as_bytes()).await.unwrap();
        let mut pending = String::new();
        let mut buf = [0u8; 1024];
        loop {
            let n = match socket.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            pending.push_str(&String::from_utf8_lossy(&buf[..n]));
            while let Some(at) = pending.find(['\r', '\n', '\u{3}', '\u{4}']) {
                let line: String = pending.drain(..=at).collect();
                let line = line.trim_end_matches(['\r', '\n']).to_string();
                if line.is_empty() && !pending.is_empty() {
                    continue;
                }
                seen.lock().unwrap().push(line.clone());
                if let Some(out) = answer(&line) {
                    socket.write_all(out.as_bytes()).await.unwrap();
                }
            }
        }
    });
    typed
}

/// Consoles are one global for the agent; the tests take turns.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

static PRIVILEGED: Mutex<bool> = Mutex::new(false);

fn ios(line: &str) -> Option<String> {
    Some(match line {
        "" => if *PRIVILEGED.lock().unwrap() { "\r\nRouter#".into() } else { "\r\nRouter>".into() },
        "enable" => {
            *PRIVILEGED.lock().unwrap() = true;
            "\r\nRouter#".into()
        }
        "terminal length 0" => "terminal length 0\r\nRouter#".into(),
        "show running-config" => "show running-config\r\nBuilding configuration...\r\n\r\nCurrent configuration : 90 bytes\r\n!\r\nversion 12.4\r\nhostname Router\r\n!\r\ninterface FastEthernet0/0\r\n ip address 10.0.0.1 255.255.255.0\r\n!\r\nend\r\n\r\nRouter#".into(),
        "configure terminal" => "Enter configuration commands, one per line.  End with CNTL/Z.\r\nRouter(config)#".into(),
        "end" => "\r\nRouter#".into(),
        "write memory" => "Building configuration...\r\n[OK]\r\nRouter#".into(),
        "bogus" => "bogus\r\n% Invalid input detected at '^' marker.\r\nRouter(config)#".into(),
        _ => format!("{line}\r\nRouter(config)#"),
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cisco_configuration_is_read_and_written_through_the_console() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let dir = Dir::new("cisco");
    let (tx, _rx) = mpsc::channel(64);
    let _consoles = Consoles::new(dir.path().to_path_buf(), tx);
    cisco_device(&dir, "l1", "n1", true);
    let typed = fake(
        dir.path(),
        "l1",
        "n1",
        "\r\nPress RETURN to get started!\r\n",
        ios,
    )
    .await;

    let read = devconfig::read(&json!({"vendor": "cisco", "lab": "l1", "node": "n1"}))
        .await
        .unwrap();
    let text = read["text"].as_str().unwrap();
    assert!(
        text.contains("hostname Router") && text.contains("ip address 10.0.0.1"),
        "{text}"
    );
    assert!(!text.contains("Building configuration"));

    // replace is the default, and a running Cisco device refuses it instead of quietly merging
    let why = devconfig::write(
        &json!({"vendor": "cisco", "lab": "l1", "node": "n1", "text": "hostname R9\n"}),
    )
    .await
    .unwrap_err();
    assert!(
        why.contains("running and cannot take a whole replacement"),
        "{why}"
    );

    let wrote = devconfig::write(
        &json!({"vendor": "cisco", "lab": "l1", "node": "n1", "mode": "merge",
        "text": "hostname R9\ninterface Fa0/0\n no shutdown\nbogus\n"}),
    )
    .await
    .unwrap();
    assert_eq!(wrote["applied"], 4);
    assert_eq!(wrote["saved"], true);
    assert_eq!(wrote["mode"], "merge");
    assert_eq!(wrote["errors"][0]["line"], "bogus");
    assert!(wrote["errors"][0]["message"]
        .as_str()
        .unwrap()
        .starts_with("% Invalid input"));
    let typed = typed.lock().unwrap().clone();
    let at = |s: &str| {
        typed
            .iter()
            .position(|l| l == s)
            .unwrap_or_else(|| panic!("{s} not typed in {typed:?}"))
    };
    assert!(
        at("configure terminal") < at("hostname R9")
            && at("hostname R9") < at("end")
            && at("end") < at("write memory")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_juniper_configuration_is_read_and_loaded_through_the_console() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let dir = Dir::new("junos");
    let (tx, _rx) = mpsc::channel(64);
    let _consoles = Consoles::new(dir.path().to_path_buf(), tx);
    let loading = Arc::new(Mutex::new(false));
    let state = loading.clone();
    let typed = fake(dir.path(), "l1", "n2", "\r\nvjunos (ttyu0)\r\n\r\nlogin: ", move |line| {
        let mut loading = state.lock().unwrap();
        if *loading {
            if line == "\u{4}" {
                *loading = false;
                return Some("load complete\r\n\r\n[edit]\r\nroot@vjunos# ".into());
            }
            return None;
        }
        Some(match line {
            "root" => "root\r\nPassword:".into(),
            "" => "\r\nroot@vjunos> ".into(),
            "show configuration | display set | no-more" => "show configuration | display set | no-more\r\nset version 23.2R1\r\nset system host-name vjunos\r\n\r\nroot@vjunos> ".into(),
            "configure" => "Entering configuration mode\r\n\r\n[edit]\r\nroot@vjunos# ".into(),
            "delete" => "Delete everything under this level? [yes,no] (no) ".into(),
            "yes" => "\r\n\r\n[edit]\r\nroot@vjunos# ".into(),
            "load set terminal" | "load override terminal" => {
                *loading = true;
                "[Type ^D at a new line to end input]\r\n".into()
            }
            "commit" => "commit complete\r\n\r\n[edit]\r\nroot@vjunos# ".into(),
            "exit" => "Exiting configuration mode\r\n\r\nroot@vjunos> ".into(),
            other => format!("{other}\r\nroot@vjunos> "),
        })
    })
    .await;

    let read = devconfig::read(&json!({"vendor": "junos", "lab": "l1", "node": "n2"}))
        .await
        .unwrap();
    assert_eq!(
        read["text"],
        "set version 23.2R1\nset system host-name vjunos\n"
    );

    // a whole configuration in the set form: everything is deleted and the text loaded, then one commit (`load override terminal` would
    // refuse set lines)
    let wrote = devconfig::write(&json!({"vendor": "junos", "lab": "l1", "node": "n2",
        "text": "set system host-name edge1\nset system root-authentication encrypted-password \"$6$x\"\nset interfaces ge-0/0/0 unit 0 family inet address 10.1.1.1/24\n"})).await.unwrap();
    assert_eq!(wrote["saved"], true);
    let typed_lines = typed.lock().unwrap().clone();
    let at = |s: &str| {
        typed_lines
            .iter()
            .position(|l| l == s)
            .unwrap_or_else(|| panic!("{s} not typed in {typed_lines:?}"))
    };
    assert!(at("configure") < at("top") && at("top") < at("delete") && at("delete") < at("yes"));
    assert!(
        at("yes") < at("load set terminal")
            && at("load set terminal") < at("set system host-name edge1")
    );
    assert!(at("set system host-name edge1") < at("commit"));
    assert_eq!(
        typed_lines.iter().filter(|l| *l == "commit").count(),
        1,
        "{typed_lines:?}"
    );
    assert!(
        !typed_lines.iter().any(|l| l == "load override terminal"),
        "{typed_lines:?}"
    );
    assert_eq!(wrote["mode"], "replace");

    // merge is explicit and uses the set form
    let merged = devconfig::write(
        &json!({"vendor": "junos", "lab": "l1", "node": "n2", "mode": "merge",
        "text": "set system host-name edge2\n"}),
    )
    .await
    .unwrap();
    assert_eq!(merged["mode"], "merge");
    let typed = typed.lock().unwrap().clone();
    assert!(typed.iter().any(|l| l == "load set terminal"), "{typed:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_configuration_for_a_cisco_device_that_is_off_waits_for_its_next_start() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let dir = Dir::new("staged");
    let (tx, _rx) = mpsc::channel(64);
    let _consoles = Consoles::new(dir.path().to_path_buf(), tx);
    let device = cisco_device(&dir, "l1", "n3", false);
    std::fs::write(device.join("nvram_00003"), b"old").unwrap();
    let wrote = devconfig::write(&json!({"vendor": "cisco", "lab": "l1", "node": "n3",
        "text": "hostname R3\r\ninterface Fa0/0\n no shutdown\n"}))
    .await
    .unwrap();
    assert_eq!(wrote["staged"], true);
    assert_eq!(
        std::fs::read_to_string(device.join("pending-config.txt")).unwrap(),
        "hostname R3\ninterface Fa0/0\n no shutdown\n"
    );
    assert!(
        !device.join("nvram_00003").exists(),
        "an old NVRAM would win over the new text"
    );
    // reading a device that is off says what to do
    let why = devconfig::read(&json!({"vendor": "cisco", "lab": "l1", "node": "n3"}))
        .await
        .unwrap_err();
    assert!(why.starts_with("Switch the device on first"), "{why}");
}

/// A Junos console that is logged in at `root@vjunos>`. `stuck`: it starts in the middle of a `load set terminal` (an attempt that was cut
/// short), where Enter is text and only Ctrl-C or Ctrl-D ends it. `after_load`: what it prints when the input ends. `shows_prompt`: whether
/// `load set terminal` prints its "Type ^D" line.
async fn junos_console(
    dir: &Dir,
    node: &str,
    stuck: bool,
    after_load: &'static str,
    shows_prompt: bool,
) -> Typed {
    let loading = Arc::new(Mutex::new(stuck));
    let state = loading.clone();
    fake(dir.path(), "l1", node, "\r\nroot@vjunos> ", move |line| {
        let mut loading = state.lock().unwrap();
        if line == "\u{3}" {
            *loading = false;
            return Some("^C\r\nroot@vjunos> ".into());
        }
        if *loading {
            if line == "\u{4}" {
                *loading = false;
                return Some(after_load.into());
            }
            return None;
        }
        Some(match line {
            "" => "\r\nroot@vjunos> ".into(),
            "configure" => "Entering configuration mode\r\n\r\n[edit]\r\nroot@vjunos# ".into(),
            "load set terminal" | "load override terminal" => {
                *loading = true;
                if shows_prompt {
                    "[Type ^D at a new line to end input]\r\n".into()
                } else {
                    "\r\n[edit]\r\nroot@vjunos# ".into()
                }
            }
            "commit" => "commit complete\r\n\r\n[edit]\r\nroot@vjunos# ".into(),
            "rollback 0" => "rollback 0\r\nload complete\r\n\r\n[edit]\r\nroot@vjunos# ".into(),
            other => format!("{other}\r\n[edit]\r\nroot@vjunos# "),
        })
    })
    .await
}

fn consoles(dir: &Dir) -> (Consoles, mpsc::Receiver<nervi_proto::Frame>) {
    let (tx, rx) = mpsc::channel(64);
    (Consoles::new(dir.path().to_path_buf(), tx), rx)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_juniper_console_left_in_the_middle_of_a_load_is_recovered_before_the_next_one() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let dir = Dir::new("junos-stuck");
    let _consoles = consoles(&dir);
    let typed = junos_console(
        &dir,
        "n4",
        true,
        "load complete\r\n[edit]\r\nroot@vjunos# ",
        true,
    )
    .await;
    let wrote = devconfig::write(&json!({"vendor": "junos", "lab": "l1", "node": "n4", "mode": "merge", "text": "set system host-name a\n"})).await.unwrap();
    assert_eq!(wrote["saved"], true);
    let typed = typed.lock().unwrap().clone();
    assert!(
        typed.contains(&"set system host-name a".to_string()),
        "{typed:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_juniper_load_the_device_refuses_says_what_the_device_printed_and_rolls_back() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let dir = Dir::new("junos-refused");
    let _consoles = consoles(&dir);
    let typed = junos_console(&dir, "n5", false, "terminal:2:(5) syntax error, expecting <statement>\r\nerror: error recovery ignores input until this point\r\nload complete (1 errors)\r\n[edit]\r\nroot@vjunos# ", true).await;
    let why = devconfig::write(&json!({"vendor": "junos", "lab": "l1", "node": "n5", "mode": "merge", "text": "set system host-name a\nset bogus statement\n"})).await.unwrap_err();
    assert!(
        why.contains("nothing was changed") && why.contains("syntax error, expecting <statement>"),
        "{why}"
    );
    assert!(
        why.contains("line 2 of the text, at column 5") && why.contains("set bogus statement"),
        "{why}"
    );
    assert!(typed.lock().unwrap().contains(&"rollback 0".to_string()));
    assert!(!typed.lock().unwrap().contains(&"commit".to_string()));
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_sent_to_a_juniper_console_that_does_not_ask_for_the_text() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let dir = Dir::new("junos-no-prompt");
    let _consoles = consoles(&dir);
    let typed = junos_console(&dir, "n6", false, "", false).await;
    let why = devconfig::write(&json!({"vendor": "junos", "lab": "l1", "node": "n6", "mode": "merge", "text": "set system host-name a\n"})).await.unwrap_err();
    assert!(
        why.contains("did not start taking the configuration") && why.contains("root@vjunos#"),
        "{why}"
    );
    assert!(
        !typed
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("host-name")),
        "the text must not reach the CLI as commands"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_whole_juniper_configuration_without_its_root_password_is_refused_before_anything_is_typed(
) {
    let _turn = ONE_AT_A_TIME.lock().await;
    let dir = Dir::new("junos-no-root");
    let _consoles = consoles(&dir);
    let typed = junos_console(
        &dir,
        "n7",
        false,
        "load complete\r\n[edit]\r\nroot@vjunos# ",
        true,
    )
    .await;
    let why = devconfig::write(
        &json!({"vendor": "junos", "lab": "l1", "node": "n7", "text": "set system host-name a\n"}),
    )
    .await
    .unwrap_err();
    assert!(
        why.contains("root-authentication") && why.contains("Nothing was changed"),
        "{why}"
    );
    assert!(
        typed.lock().unwrap().is_empty(),
        "the console was not touched"
    );
}

/// A Junos console like production's (2026-11-03): after Ctrl-D it prints its error at once but goes on reading for a moment before it shows
/// the prompt. Whatever is typed in that moment is swallowed as text, so a `rollback 0` typed there never runs.
#[tokio::test(flavor = "multi_thread")]
async fn after_a_refused_load_the_rollback_is_typed_at_the_prompt_and_confirmed() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let dir = Dir::new("junos-slow-error");
    let _consoles = consoles(&dir);
    std::fs::create_dir_all(dir.path().join("l1")).unwrap();
    let listener = UnixListener::bind(dir.path().join("l1").join("n8.serial")).unwrap();
    let swallowed: Typed = Arc::default();
    let commands: Typed = Arc::default();
    let (lost, ran) = (swallowed.clone(), commands.clone());
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let (mut reader, writer) = socket.into_split();
        let writer = Arc::new(tokio::sync::Mutex::new(writer));
        writer
            .lock()
            .await
            .write_all(b"\r\nroot@vjunos# ")
            .await
            .unwrap();
        let (mut loading, mut busy_until) = (false, std::time::Instant::now());
        let mut pending = String::new();
        let mut buf = [0u8; 1024];
        loop {
            let n = match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            pending.push_str(&String::from_utf8_lossy(&buf[..n]));
            while let Some(at) = pending.find(['\r', '\n', '\u{3}', '\u{4}']) {
                let line: String = pending.drain(..=at).collect();
                let line = line.trim_end_matches(['\r', '\n']).to_string();
                if std::time::Instant::now() < busy_until {
                    lost.lock().unwrap().push(line);
                    continue;
                }
                if loading {
                    if line == "\u{4}" {
                        loading = false;
                        writer
                            .lock()
                            .await
                            .write_all(b"terminal:2:(5) syntax error: bogus\r\n")
                            .await
                            .unwrap();
                        busy_until =
                            std::time::Instant::now() + std::time::Duration::from_millis(600);
                        let late = writer.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(std::time::Duration::from_millis(600)).await;
                            late.lock()
                                .await
                                .write_all(
                                    b"load complete (1 errors)\r\n\r\n[edit]\r\nroot@vjunos# ",
                                )
                                .await
                                .unwrap();
                        });
                    }
                    continue;
                }
                ran.lock().unwrap().push(line.clone());
                let answer = match line.as_str() {
                    "load set terminal" => {
                        loading = true;
                        "[Type ^D at a new line to end input]\r\n".to_string()
                    }
                    "rollback 0" => {
                        "rollback 0\r\nload complete\r\n\r\n[edit]\r\nroot@vjunos# ".into()
                    }
                    "\u{3}" => "^C\r\n[edit]\r\nroot@vjunos# ".into(),
                    other => format!("{other}\r\n[edit]\r\nroot@vjunos# "),
                };
                writer
                    .lock()
                    .await
                    .write_all(answer.as_bytes())
                    .await
                    .unwrap();
            }
        }
    });
    let why = devconfig::write(
        &json!({"vendor": "junos", "lab": "l1", "node": "n8", "mode": "merge",
        "text": "set system host-name a\nset bogus\n"}),
    )
    .await
    .unwrap_err();
    assert!(
        swallowed.lock().unwrap().is_empty(),
        "typed while the device was still reading: {:?}",
        swallowed.lock().unwrap()
    );
    assert!(commands.lock().unwrap().contains(&"rollback 0".to_string()));
    assert!(
        why.contains("nothing was changed") && why.contains("syntax error: bogus"),
        "{why}"
    );
    assert!(why.contains("line 2 of the text"), "{why}");
}

/// A serial console has no flow control: the text is typed a line at a time and never far ahead of the device's echo, so a slow device is
/// never handed more than a few hundred bytes at once (885 bytes at once lost characters on production, 2026-11-03).
#[tokio::test(flavor = "multi_thread")]
async fn a_long_juniper_configuration_is_typed_a_little_ahead_of_the_echo() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let dir = Dir::new("junos-paced");
    let _consoles = consoles(&dir);
    std::fs::create_dir_all(dir.path().join("l1")).unwrap();
    let listener = UnixListener::bind(dir.path().join("l1").join("n9.serial")).unwrap();
    let biggest = Arc::new(Mutex::new(0usize));
    let seen = biggest.clone();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.write_all(b"\r\nroot@vjunos# ").await.unwrap();
        let mut loading = false;
        let mut pending = String::new();
        let mut buf = [0u8; 8192];
        loop {
            // a slow device: it reads every 20 ms and echoes what it got
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let n = match socket.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if loading {
                {
                    let mut biggest = seen.lock().unwrap();
                    *biggest = (*biggest).max(n);
                }
                socket.write_all(&buf[..n]).await.unwrap();
            }
            pending.push_str(&String::from_utf8_lossy(&buf[..n]));
            while let Some(at) = pending.find(['\r', '\n', '\u{4}']) {
                let line: String = pending.drain(..=at).collect();
                let line = line.trim_end_matches(['\r', '\n']).to_string();
                let answer = if loading {
                    if line != "\u{4}" {
                        continue;
                    }
                    loading = false;
                    "load complete\r\n\r\n[edit]\r\nroot@vjunos# ".to_string()
                } else if line == "load set terminal" {
                    loading = true;
                    "[Type ^D at a new line to end input]\r\n".to_string()
                } else if line == "commit" {
                    "commit complete\r\n\r\n[edit]\r\nroot@vjunos# ".to_string()
                } else {
                    format!("{line}\r\n[edit]\r\nroot@vjunos# ")
                };
                socket.write_all(answer.as_bytes()).await.unwrap();
            }
        }
    });
    let text: String = (0..60).map(|i| format!("set interfaces ge-0/0/{i} description \"a port that goes to the next switch over there\"\n")).collect();
    assert!(text.len() > 4000);
    let wrote = devconfig::write(
        &json!({"vendor": "junos", "lab": "l1", "node": "n9", "mode": "merge", "text": text}),
    )
    .await
    .unwrap();
    assert_eq!(wrote["applied"], 60);
    let biggest = *biggest.lock().unwrap();
    assert!(
        biggest <= 400,
        "the device was handed {biggest} bytes at once"
    );
}
