# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v1.0.0] - 2026-12-07

Initial release.

### Added

- Declarative nftables firewall: IP groups, service groups,
  address-port pair groups (concatenated sets), filter rules and NAT
  (masquerade, snat, dnat, redirect), rendered into one `inet` table.
- Definition layers for all hosts, inventory groups and individual hosts.
- Tables named `nb-nft-<hash>` after the SHA-256 of their content.
- Actions: `hash`, `install`, `switch`, `apply` and `rollback`.
- Atomic table switch with a watchdog on the host that rolls back when
  Ansible cannot reconnect.
- Drift detection for managed tables changed outside Ansible.
- The active table is loaded at boot by the `nb-nft` systemd service.
- `nft_revalidate_connections` (default `false`): after a switch, open
  connections that the new rules no longer accept are cut; connections
  the rules accept continue.
- Molecule tests for Ubuntu 24.04 and 26.04, and GitHub Actions workflows
  for CI and releases.

[v1.0.0]: https://github.com/Maksym-Ototiuk/ansible-role-nft/releases/tag/v1.0.0
