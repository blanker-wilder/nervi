# Nervi

Nervi turns a Linux computer you already own into a network lab. Routers, switches and Linux hosts run as containers and virtual
machines on that computer, and their consoles open in a web browser.

It is the lab engine of a learning platform for networking and DevOps, published here under the MIT licence.

## What is in this repository

| Crate | What it does |
|---|---|
| `nervi-agent` | Runs on the lab computer. Enrols with a one-time code, then starts and stops LXC containers and QEMU/libvirt virtual machines, wires their ports into bridges, serves their serial consoles and screens, captures traffic on a cable, checks the machine (`nervi-agent doctor`) and updates itself from signed releases. |
| `nervi-proto` | The wire protocol between agent and hub: one WebSocket, binary frames `[type u8][channel u32][payload]`, JSON-RPC on channel 0, one channel per console or stream. |
| `nervi-hub` | The server the agents connect to. It keeps one session per computer and passes requests from a web application to the right agent. |
| `nervi-relay` | Carries consoles when a learner's network blocks a direct connection to the lab computer. |
| `nervi-guest` | A small agent inside a virtual machine, used to check a lab's state from the inside. |

```
 browser ──► web application ──► nervi-hub ◄══ WebSocket ══► nervi-agent ──► LXC containers, QEMU VMs, bridges
                    │                                             ▲
                    └──────────── consoles via nervi-relay ───────┘   (when a direct connection is blocked)
```

## Requirements

* Linux, x86_64 or arm64.
* For containers: LXC. For virtual machines: libvirt with QEMU and `qemu-img`.
* `nervi-agent doctor` lists what is missing; `nervi-agent doctor --install-deps` installs it on Debian, Ubuntu and Raspberry Pi OS.
* Rust (the version in `rust-toolchain.toml`) to build.

## Build and test

```bash
touch crates/nervi-agent/assets/dynamips-x86_64   # build without the embedded Dynamips (see below)
cargo build --release
cargo test --workspace
```

**Cisco IOS routers** run under [Dynamips](https://github.com/GNS3/dynamips) (GPL-2.0), which the agent embeds on x86_64. It is not in
this repository; `script/build_dynamips.sh` builds it from the upstream source. See `crates/nervi-agent/assets/README.md`.

**Release signing:** an agent only installs updates signed with the key compiled into it. Set `NERVI_RELEASE_PUBKEY` when you build a
release; without it, the agent trusts the first release key it is given (at enrolment or with `--release-key`) and refuses any other.

## Run

```bash
nervi-agent enroll --hub wss://YOUR-SITE/nervi/ws --code CODE
nervi-agent run
```

`nervi-hub` and `nervi-relay` read their settings from the environment; the variables are listed at the top of each crate's
`src/main.rs`.

## Status and limits

* Nervi has run the labs of one learning platform in production. This is its first public release.
* **The hub expects a web application behind it** (it forwards agent events to it and takes requests from it). That application is not
  part of this repository and its API is not yet documented here. Documenting it, with a small example application, is the next step.
* Some code comments refer to design notes of the platform Nervi was built for (for example "PROMPT.md item 76"). Those notes are not
  public; the comments still describe the code beside them.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report a vulnerability privately as described in [SECURITY.md](SECURITY.md), not in an issue.

## Licence

MIT, see [LICENSE](LICENSE). Dynamips, when you build it in, is GPL-2.0; see [THIRD_PARTY.md](THIRD_PARTY.md).
