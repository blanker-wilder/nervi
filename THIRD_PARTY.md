# Third-party software

| Software | Licence | How Nervi uses it |
|---|---|---|
| [Dynamips](https://github.com/GNS3/dynamips) 0.2.25 | GPL-2.0 | Optional. On x86_64 the agent can embed a static, unmodified build and runs it as a separate program for Cisco IOS routers. Not in this repository; `script/build_dynamips.sh` builds it from the upstream source tarball. Anyone who ships an agent binary with it inside must include the GPL-2.0 text and offer the source. |

Rust dependencies and their licences are listed in `Cargo.lock`; `cargo license` or `cargo deny check licenses` reports them.
