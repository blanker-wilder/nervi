# Contributing

Thank you for helping.

* **Bugs and ideas:** open an issue. Say what you ran, what you expected and what happened; include `nervi-agent doctor --json` for
  agent problems.
* **Pull requests:** keep each one to one change. Run `cargo fmt`, `cargo clippy --workspace` and `cargo test --workspace` first.
* **Tests:** a change in behaviour comes with a test. Tests that need a real lab computer (a TUN device, network rights, a Cisco image) are marked `#[ignore]`; run them on a lab
  machine with `cargo test -- --ignored`.
* **Licence:** by contributing you agree that your work is released under the MIT licence of this project.
