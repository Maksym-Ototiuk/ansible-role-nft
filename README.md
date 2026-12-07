# Ansible Role: nft

Declarative nftables firewall for Ubuntu.

The firewall is declared as data: IP groups, service groups, address-port
pairs, rules and NAT. The role renders that data into one nftables table
in the `inet` family and names the table after the hash of its content:
`nb-nft-<hash>`. A new rule set is loaded next to the running one as an
inactive table, then activated in one atomic step. If Ansible cannot
reconnect to the host afterwards, a watchdog on the host switches back
after 10 seconds.

## Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Example playbook](#example-playbook)
- [Actions](#actions)
- [Role variables](#role-variables)
- [Definition](#definition)
  - [IP groups](#ip-groups)
  - [Service groups](#service-groups)
  - [Pair groups](#pair-groups)
  - [Rules](#rules)
  - [NAT](#nat)
- [Layering across the inventory](#layering-across-the-inventory)
- [Table hash](#table-hash)
- [How a switch works](#how-a-switch-works)
  - [Existing connections are not cut](#existing-connections-are-not-cut)
  - [Cutting connections the new rules no longer allow](#cutting-connections-the-new-rules-no-longer-allow)
- [Connectivity check and rollback](#connectivity-check-and-rollback)
- [Drift detection](#drift-detection)
- [Boot persistence](#boot-persistence)
- [Caveats](#caveats)

## Features

- Rules defined as data, with IP groups, service groups and address-port
  pairs as named nftables sets.
- Address-port pairs as concatenated sets (`ip daddr . tcp dport @set`).
- NAT: masquerade, snat, dnat (with port) and redirect.
- IPv4 and IPv6 in one `inet` table; mixed groups are split by family.
- Lists in rule fields become nftables sets, not one rule per value.
- Every table is identified by the hash of its content.
- Atomic switch between tables; established connections are kept.
- Automatic rollback when Ansible cannot reconnect after a switch.
- Layers for all hosts, inventory groups and individual hosts.
- Idempotent; check mode (`--check`) reports what would change.

## Requirements

- Ansible (ansible-core) 2.16 or later.
- On the managed hosts: the `nftables` package installed (the role does
  not install it), and privilege escalation (`become: true`).
- Linux 5.6 or later (intervals in concatenated sets).

Supported and tested platforms:

| Platform         | Codename |
|------------------|----------|
| Ubuntu 24.04 LTS | noble    |
| Ubuntu 26.04 LTS | resolute |

Do not run this role together with UFW, firewalld or another tool that
replaces the whole nftables rule set: see [Caveats](#caveats).

## Installation

The role is published on
[Ansible Galaxy](https://galaxy.ansible.com/ui/standalone/roles/Maksym-Ototiuk/nft/)
as `Maksym-Ototiuk.nft`. Pin it to a release in the `requirements.yml` of
your Ansible project:

```yaml
# requirements.yml
roles:
  - name: Maksym-Ototiuk.nft
    version: v1.0.0
```

```bash
ansible-galaxy install -r requirements.yml
```

Or install it directly:

```bash
ansible-galaxy role install Maksym-Ototiuk.nft,v1.0.0
```

The role is installed into the default roles path (`~/.ansible/roles`);
add `-p roles/` to install it into the project instead. Reference it in
playbooks as `Maksym-Ototiuk.nft`. The role needs no collections.

### Installing under a local name

To use a shorter name in your playbooks, set `name` in
`requirements.yml`. The role is downloaded from Galaxy as usual, but
installed under the name you choose:

```yaml
# requirements.yml
roles:
  - src: Maksym-Ototiuk.nft
    name: nft
    version: v1.0.0
```

```bash
ansible-galaxy install -r requirements.yml
```

The role is then available as `nft`:

```yaml
- name: Configure firewall
  hosts: all
  become: true
  roles:
    - nft
```

To upgrade, change `version` and run
`ansible-galaxy install -r requirements.yml --force`.

### Installing from GitHub

```yaml
# requirements.yml
roles:
  - src: https://github.com/Maksym-Ototiuk/ansible-role-nft.git
    scm: git
    name: nft
    version: v1.0.0
```

Available versions are listed in [CHANGELOG.md](CHANGELOG.md). The role
follows [Semantic Versioning](https://semver.org/).

## Example playbook

```yaml
- name: Configure firewall
  hosts: all
  become: true
  roles:
    - Maksym-Ototiuk.nft
```

The rules come from inventory variables:

```yaml
# group_vars/all.yml
nft_common:
  ip_groups:
    mgmt:                     # IP group named "mgmt"
      - 10.0.0.0/8
      - "2001:db8::/32"
  service_groups:
    web:                      # service group named "web"
      - tcp/80
      - tcp/443
  rules:
    ssh:                      # rule named "ssh"
      src: mgmt
      proto: tcp
      dport: 22
      comment: SSH from the management network
    web_access:               # rule named "web_access"
      service: web
      comment: Web server
```

What this does:

- `ssh`: accepts TCP connections to port 22 **of this host** from the
  addresses in the IP group `mgmt`.
- `web_access`: accepts connections to TCP ports 80 and 443 (the service
  group `web`) **of this host** from **any** address.
- A rule without `chain` filters traffic to the host itself (`input`),
  without `src` accepts any source, and without `action` accepts.
- Every other incoming connection is dropped (input policy `drop`).
  Replies to the host's own connections are accepted by the
  [base rules](#rules), and outgoing traffic is not filtered (output
  policy `accept`).

Rule names and group names are separate: a rule could also be called
`web`. The rendered rules of the input chain (counters left out):

```text
ip saddr @ip_mgmt_v4 tcp dport 22 accept comment "SSH from the management network (ssh)"
ip6 saddr @ip_mgmt_v6 tcp dport 22 accept comment "SSH from the management network (ssh)"
meta l4proto . th dport @svc_web accept comment "Web server (web_access)"
```

The `mgmt` group holds IPv4 and IPv6 networks, so the `ssh` rule is
written once per address family.

## Actions

`nft_action` selects what the role does. Pass it on the command line,
for example `-e nft_action=hash`.

| Action     | What it does                                                                  |
|------------|-------------------------------------------------------------------------------|
| `hash`     | Computes the hash and reports the tables on the host and the plan. Changes nothing. |
| `install`  | Loads the rules into `nb-nft-<hash>`, inactive. Traffic is not affected.      |
| `switch`   | Activates `nb-nft-<hash>` and deactivates the active table, with a [connectivity check](#connectivity-check-and-rollback). |
| `apply`    | `install`, then `switch`. The default.                                        |
| `rollback` | Activates the inactive table again, with the same connectivity check.         |

`install` keeps at most two managed tables: when the host already has two
or more, the inactive ones are deleted before the new table is loaded.
After every `apply` the host therefore holds the new, active table and the
previous, inactive one, which `rollback` can reactivate.

`switch` and `rollback` take an explicit table with `nft_target_table`.
`rollback` needs it when the host has more than one inactive table.

Example report (`-e nft_action=hash`):

```text
Declared rules: hash 56d25194, table nb-nft-56d25194 (sha256 56d25194db04...)
Managed tables on the host: nb-nft-7035d13d (active), nb-nft-d032c5f0 (dormant)
Table nb-nft-56d25194: not installed
Plan for apply: delete nb-nft-d032c5f0, install nb-nft-56d25194, switch from nb-nft-7035d13d to nb-nft-56d25194
```

## Role variables

| Variable               | Default            | Purpose                                                       |
|------------------------|--------------------|---------------------------------------------------------------|
| `nft_action`           | `apply`            | See [Actions](#actions).                                      |
| `nft_common`           | `{}`               | Definition for every host.                                    |
| `nft_group`            | `{}`               | Definition for an inventory group.                            |
| `nft_host`             | `{}`               | Definition for a single host.                                 |
| `nft`                  | `{}`               | Complete definition; if non-empty, the three layers are ignored. |
| `nft_input_policy`     | `drop`             | Policy of the input chain.                                    |
| `nft_forward_policy`   | `drop`             | Policy of the forward chain.                                  |
| `nft_output_policy`    | `accept`           | Policy of the output chain.                                   |
| `nft_base_rules`       | `true`             | Add the [base rules](#rules) to the filter chains.            |
| `nft_counters`         | `true`             | Add a counter to every declared rule.                         |
| `nft_revalidate_connections` | `false`      | After a switch, cut open connections the new rules no longer accept. See [Cutting connections](#cutting-connections-the-new-rules-no-longer-allow). |
| `nft_table_prefix`     | `nb-nft-`          | Prefix of the managed table names.                            |
| `nft_hash_length`      | `8`                | Number of hash characters in the table name (4-64).           |
| `nft_watchdog_timeout` | `10`               | Seconds after a switch until the watchdog rolls back.         |
| `nft_confirm_timeout`  | `7`                | Seconds Ansible tries to reconnect; must be below `nft_watchdog_timeout`. |
| `nft_recover_timeout`  | `60`               | Seconds to wait for the host after a rollback.                |
| `nft_switch_confirm`   | `true`             | `false`: never confirm, so every switch is rolled back. For testing. |
| `nft_target_table`     | `""`               | Table to activate with `switch` or `rollback`.                |
| `nft_persist`          | `true`             | Load the active table at boot. See [Boot persistence](#boot-persistence). |
| `nft_show_rules`       | `false`            | Print the full table definition in the report.                |
| `nft_config_dir`       | `/etc/nb-nft`      | Table files on the host.                                      |
| `nft_run_dir`          | `/run/nb-nft`      | Working files of a switch.                                    |
| `nft_watchdog_path`    | `/usr/local/sbin/nb-nft-watchdog` | Where the watchdog script is installed.        |

If the definition is empty for a host, the role does nothing on that host
(except `rollback`, and `switch` with `nft_target_table`).

## Definition

A definition is a dictionary with up to five keys. It is always the value
of one of the layer variables: `nft_common`, `nft_group`, `nft_host` or
`nft` (see [Layering](#layering-across-the-inventory)). The keys are not
role variables of their own: a top-level `rules:` variable is ignored.

```yaml
nft_common:
  ip_groups: {}       # name -> addresses
  service_groups: {}  # name -> protocol/port entries
  pair_groups: {}     # name -> address . port entries
  rules: {}           # name -> rule
  nat: {}             # name -> NAT rule
```

Names of groups and rules are labels chosen by you; group names may
contain letters, digits and `_`. Lists can be written one item per line
(as in the examples below) or inline (`[tcp/80, tcp/443]`); both mean the
same in YAML. Quote IPv6 addresses (`"2001:db8::/32"`).

The role validates the definition before anything is changed: unknown
fields, unknown groups and invalid values fail with a message naming the
rule. The rendered table is also checked with `nft -c` on the host.

### IP groups

```yaml
nft_common:
  ip_groups:
    mgmt:
      - 10.0.0.0/8
      - 192.0.2.10
      - "2001:db8::/32"
    blocked:
      - 198.51.100.66
      - 198.51.100.70-198.51.100.80
```

Entries are addresses, networks or ranges (`first-last`). Each group
becomes up to two sets, `ip_<name>_v4` and `ip_<name>_v6`, with
overlapping entries merged.

### Service groups

```yaml
nft_common:
  service_groups:
    web:
      - tcp/80
      - tcp/443
    dns:
      - tcp/53
      - udp/53
    passive_ftp:
      - tcp/60000-61000
```

Entries are `proto/port` or `port/proto`. The long form
`{proto: [tcp, udp], port: 53}` is the same as `tcp/53` and `udp/53`. Protocols: `tcp`, `udp`, `sctp`, `dccp`, `udplite`. Ports are
numbers or ranges (`60000-61000` or `60000:61000`). A group becomes the
set `svc_<name>` of type `inet_proto . inet_service`, matched as
`meta l4proto . th dport @svc_<name>`.

### Pair groups

Address-port pairs, stored as concatenated sets:

```yaml
nft_common:
  pair_groups:
    backends:                 # one pair group named "backends"
      - 10.0.1.10 . 8080
      - {addr: 10.0.1.11, port: [8080, 8081]}
      - {addr: 10.0.2.0/24, port: 9000-9100}
      - {addr: "2001:db8::10", port: 443}
```

This is one group, `backends`, with these pairs: 10.0.1.10 port 8080,
10.0.1.11 ports 8080 and 8081, every address of 10.0.2.0/24 with ports
9000-9100, and 2001:db8::10 port 443. An entry is either the string
`ADDRESS . PORT` (spaces around the dot) or `{addr: ..., port: ...}`,
where `port` may be a list or a range.

A group becomes `pair_<name>_v4` (`ipv4_addr . inet_service`) and
`pair_<name>_v6`. Rules use it with `src_pair` (source address and
destination port) or `dst_pair` (destination address and destination
port):

```yaml
nft_common:
  rules:
    to_backends:
      chain: forward
      dst_pair: backends
      proto: tcp
```

`to_backends` lets forwarded TCP traffic through when its destination
address and destination port form a pair of `backends`: to 10.0.1.10:8080,
but not to 10.0.1.10:8081. Rendered (counters left out):

```text
ip daddr . tcp dport @pair_backends_v4 accept comment "to_backends"
ip6 daddr . tcp dport @pair_backends_v6 accept comment "to_backends"
```

Without `proto`, the pairs match TCP and UDP.

### Rules

```yaml
nft_common:
  rules:
    ssh:
      src:
        - mgmt
        - 203.0.113.7
      proto: tcp
      dport: 22
      limit: 20/minute
      comment: SSH
```

`ssh` accepts TCP connections to port 22 of this host from the IP group
`mgmt` and from 203.0.113.7, at most 20 new connections per minute;
above that the rule stops matching and the input policy drops them.

| Field      | Description                                                                          |
|------------|--------------------------------------------------------------------------------------|
| `chain`    | `input` (default), `forward` or `output`.                                            |
| `action`   | `accept` (default), `drop` or `reject`.                                              |
| `src`      | Source: addresses, networks, ranges or IP group names; one value or a list.          |
| `dst`      | Destination, like `src`.                                                             |
| `iif`      | Incoming interface name(s). Not in `output`.                                         |
| `oif`      | Outgoing interface name(s). Not in `input`.                                          |
| `proto`    | Protocol(s): `tcp`, `udp`, `sctp`, `dccp`, `udplite`, `icmp`, `icmpv6`, `esp`, `ah`, `gre`, `igmp`. |
| `dport`    | Destination port(s) or ranges. Without `proto`: TCP and UDP.                         |
| `sport`    | Source port(s) or ranges.                                                            |
| `service`  | Service group name(s) and/or inline entries (`tcp/80`). Not with `proto` or `dport`. |
| `src_pair` | Pair group name(s): source address and destination port.                             |
| `dst_pair` | Pair group name(s): destination address and destination port.                        |
| `ct_state` | Connection state(s): `new`, `established`, `related`, `invalid`, `untracked`.        |
| `limit`    | Rate limit: `10/second`, `30/minute burst 5 packets`.                                |
| `log`      | `true` to log matches with the prefix `nb-nft <rule>: `, or a custom prefix.         |
| `raw`      | nftables expression inserted before the verdict, for anything not covered above.     |
| `comment`  | Rule comment; the rule name is appended: `SSH (ssh)`. No double quotes; at most 128 characters. |
| `enabled`  | `false` to leave the rule out, for example to disable a rule inherited from another layer. |

Rules are written in declaration order (see
[Layering](#layering-across-the-inventory)); nftables applies the first
matching verdict. A list in a field becomes an nftables set, so
`dport: [80, 443]` is one rule. Rules that mix IPv4 and IPv6 sources or
destinations are written once per address family; a rule whose groups
have no entries of a family is left out for that family.

**Base rules.** With `nft_base_rules: true`, every table starts with:

- input: accept established and related traffic, drop invalid packets,
  accept loopback, accept IPv6 neighbour discovery;
- forward: accept established and related traffic, drop invalid packets;
- output, if its policy is `drop`: accept established and related
  traffic, loopback and IPv6 neighbour discovery.

Keep them: without the established rule, a switch cuts existing
connections, including Ansible's own.

### NAT

```yaml
nft_common:
  nat:
    masquerade_lan:
      type: masquerade
      src: 10.10.0.0/24
      oif: eth0
    public_ip:
      type: snat
      src: lan
      oif: eth0
      to: 203.0.113.5
    web_to_backend:
      type: dnat
      iif: eth0
      proto: tcp
      dport: 8080
      to: 10.10.0.10:80
    web_to_backend_v6:
      type: dnat
      iif: eth0
      proto: tcp
      dport: 8080
      to: "[2001:db8::10]:80"
    transparent_proxy:
      type: redirect
      proto: tcp
      dport: 80
      to: 3128
```

- `masquerade_lan`: traffic from 10.10.0.0/24 that leaves through `eth0`
  gets the address of `eth0` as its source.
- `public_ip`: the same for the IP group `lan`, with the fixed source
  address 203.0.113.5.
- `web_to_backend`: TCP connections that arrive on `eth0` for port 8080
  are forwarded to 10.10.0.10, port 80.
- `web_to_backend_v6`: the same for IPv6, to 2001:db8::10 port 80.
- `transparent_proxy`: TCP connections to port 80 are redirected to port
  3128 of this host.

**Format of `to`:** an address (`203.0.113.5`), or an address and a port
separated by a colon (`10.10.0.10:80`). An IPv6 address itself contains
colons, so with a port it goes in square brackets: `[2001:db8::10]:80`.
Quote such values in YAML. Without a port, an IPv6 address needs no
brackets: `to: "2001:db8::10"`.

| Type         | Chain       | `to`                                         |
|--------------|-------------|----------------------------------------------|
| `masquerade` | postrouting | not used                                     |
| `snat`       | postrouting | address, optionally with port                |
| `dnat`       | prerouting  | address, optionally with port                |
| `redirect`   | prerouting  | port (optional)                              |

NAT rules take the match fields of filter rules (`src`, `dst`, `iif` or
`oif`, `proto`, `dport`, `sport`, `service`, `src_pair`, `dst_pair`),
plus `log`, `raw`, `comment` and `enabled`. The address family of `to`
selects the family of the rule. The NAT chains are only created when
NAT rules exist.

The role does not enable IP forwarding (`net.ipv4.ip_forward`), and DNAT
traffic also needs a forward rule, for example:

```yaml
nft_common:
  rules:
    forward_dnat:
      chain: forward
      ct_state: new
      raw: ct status dnat     # connections that a dnat rule redirected
```

## Layering across the inventory

```yaml
nft_effective: >-
  {{ nft if (nft | length > 0) else
     ({} | combine(nft_common, recursive=True)
         | combine(nft_group,  recursive=True)
         | combine(nft_host,   recursive=True)) }}
```

The merge is recursive: a later layer can override one field of a rule
or replace one group and inherit the rest. Lists replace lists; they are
not concatenated. Rules keep the position of their first definition:
`nft_common` first, then new rules from `nft_group`, then new rules from
`nft_host`.

```yaml
# group_vars/all.yml
nft_common:
  rules:
    ssh:
      src: mgmt
      proto: tcp
      dport: 22
    web_access:
      service: web

# host_vars/db01.yml
nft_host:
  rules:
    ssh:
      src: 192.0.2.10         # only src changes; proto and dport are inherited
    web_access:
      enabled: false          # not on this host
```

Each layer is an ordinary Ansible variable: if a host is in two groups
that both define `nft_group`, only one of the definitions is used.

## Table hash

The table name is derived from its content:

```text
definition --render--> table body (text) --sha256--> 56d25194db04... --first 8--> nb-nft-56d25194
```

1. The definition is rendered into the text of the table body
   (`filter_plugins/nb_nft.py`). Rendering is deterministic: set
   elements are sorted, groups are written in name order, rules in
   declaration order.
2. The SHA-256 of that text is taken with Ansible's `hash` filter.
3. The first `nft_hash_length` characters form the name.

```yaml
nft_hash: "{{ (nft_body | hash('sha256'))[: nft_hash_length | int] }}"
```

The hash covers the final text, so anything that changes the rules
(the definition, the policies, the base rules, a role version that
renders differently) gives a new table, and the same rules always give
the same table on every host. Reordering rules changes the hash; reordering set elements does
not.

To reuse the mechanism elsewhere: render the managed object into a
canonical text, hash it with `hash('sha256')`, and use a prefix of the
hash as a name or version. The text must not contain anything that
varies between runs (timestamps, unordered collections).

## How a switch works

Every managed table holds a complete firewall. An inactive table has the
nftables `dormant` flag: it exists in the kernel, but its chains are not
attached to any hook, so it does not see traffic.

A switch is one nftables transaction:

```text
table inet nb-nft-OLD { flags dormant; }
table inet nb-nft-NEW { }
```

The kernel applies a transaction as a whole, so there is no moment
without a firewall and no moment with a half-loaded rule set.

**Traffic is not interrupted.** Connection tracking (conntrack) is
global, not part of a table: established connections and their NAT
mappings survive the switch, and the `ct state established,related
accept` base rule of the new table lets them through. Tested with a
continuous ping and a TCP stream during 300 switches: no packet lost.

Details:

- For a few microseconds during the commit both tables are attached, and
  a packet has to be accepted by both. The overlap can only be stricter
  than either table, never more permissive.
- Counters start from zero in the new table.

### Existing connections are not cut

New rules apply to **new** connections. A connection that was open
before the switch keeps working even if the new rules would no longer
accept it: the base rule `ct state established,related accept` lets it
through, whatever the rest of the table says.

Example: you remove 192.0.2.50 from the SSH rule. New SSH connections
from 192.0.2.50 are refused at once, but an SSH session from that address
that is already open stays open until it ends. The same applies to the
first installation of the role and to NAT: an existing connection keeps
its old NAT mapping.

To cut them automatically, enable
[`nft_revalidate_connections`](#cutting-connections-the-new-rules-no-longer-allow).
To cut them by hand, delete their conntrack entries after the switch
(`conntrack` package):

```bash
conntrack -D -s 192.0.2.50                 # all connections from the address
conntrack -D -s 192.0.2.50 -p tcp --dport 22
```

### Cutting connections the new rules no longer allow

With `nft_revalidate_connections: true` (default `false`), connections
that are already open are checked against the new rules after a switch:
the ones the new rules no longer accept are cut, the ones they accept
continue without interruption.

```yaml
nft_revalidate_connections: true
```

The kernel does the check with the real rules of the table; the role does
not try to match connections against the rules itself:

1. Every accept rule also sets the conntrack mark of the connection to a
   value of its table, the first 32 bits of the table hash:
   `tcp dport 22 ct mark set 0x56d25194 accept`.
2. Packets of connections that carry the mark of the active table are
   accepted at once, as with `ct state established accept`. Replies are
   always accepted: the direction that opened the connection decides.
3. After a switch, open connections still carry the mark of the previous
   table. Their next packet from the side that opened the connection goes
   through the rules of the new table, as if it opened the connection:
   - a rule accepts it: the connection gets the new mark and continues;
   - no rule accepts it: a TCP connection is reset (`reject with tcp
     reset`), so both sides see it closed at once; other protocols are
     dropped by the chain policy.

Tested with 11 open TCP connections, 10 of them to a port that stays
allowed and one to a port the new rules removed: the 10 continued, the
one was reset.

Details:

- A rule with `limit` or `log` gets a second rule right before it, for
  established connections only, without the limit and the log. Otherwise
  the check after a switch could exceed the limit and cut allowed
  connections, or log every open connection.
- `ct_state: new` in a rule is extended with `established`, so that open
  connections can match the rule.
- A connection is checked on its next packet; an idle connection is cut
  when it next sends something.
- Connections are only cut in chains whose policy is `drop`. With policy
  `accept` the new rules allow everything that no rule drops.
- The role uses the conntrack mark (`ct mark`). Do not enable the option
  if something else on the host uses it, for example policy routing.
- Related connections (FTP data channels) inherit the mark of the
  connection they belong to. After a switch they are checked like any
  other connection and are cut unless a rule accepts them directly.
- If the watchdog rolls the switch back, connections cut in the meantime
  stay cut.
- Ansible's own SSH connection is checked too. If the new rules do not
  accept it, it is cut during the switch; the role then decides by the
  reconnect, as usual, and the watchdog rolls back.
- Turning the option on or off changes the rendered table, so the next
  `apply` installs and activates a new table.
- Needs `nft_base_rules: true`.

## Connectivity check and rollback

A switch must not lock Ansible out of the host. The role:

1. installs `nb-nft-watchdog` on the host and starts it detached from the
   SSH session (with `systemd-run`, or `setsid` without systemd);
2. the watchdog applies the switch and waits `nft_watchdog_timeout`
   (10) seconds for a confirmation file;
3. Ansible closes its SSH connection (`meta: reset_connection`) and opens
   a new one. A new TCP connection has to be accepted as `new` by the new
   rules; an existing multiplexed connection would pass as established
   and prove nothing;
4. if Ansible reconnects within `nft_confirm_timeout` (7) seconds, it
   creates the confirmation file and the switch is kept;
5. otherwise the watchdog rolls back: it reactivates the previously active
   table; if there was none, it deactivates the new table. Ansible waits
   up to `nft_recover_timeout` seconds for the host and fails with the
   watchdog's result:

```text
Switching to nb-nft-92673721 was ROLLED BACK: Ansible could not open a new
connection to the host through the new rules within 7 seconds. The previous
table (nb-nft-68c1f8c8) is active again and nb-nft-92673721 is inactive.
```

The watchdog alone decides the outcome and records it in
`/run/nb-nft/<switch>/status`; Ansible reports what it recorded, so a
confirmation that arrives too late is reported as a rollback.

The check proves that the Ansible controller can open new SSH connections.
Other administrators, monitoring and CI runners need rules of their own.

## Drift detection

Right after loading a table, the role saves `nft -s list table` (without
counters) to `/etc/nb-nft/tables/<table>.list`. Later runs compare the
live table with it:

- an inactive table that differs is deleted and loaded again by
  `install`;
- an active table that differs is reported with a warning and left
  alone: the role never modifies an active table. To restore it, run
  `rollback` and then `apply`.

## Boot persistence

With `nft_persist: true`, after every successful `apply`, `switch` or
`rollback` the active table is saved to `/etc/nb-nft/active.nft`, and the
`nb-nft` systemd service loads it at boot, before the network comes up
(after `nftables.service`, if that is enabled). Inactive tables are not
restored at boot. The file recreates the table in one transaction, so
`systemctl restart nb-nft` is safe at runtime.

## Caveats

- **Removing a rule does not cut connections that are already open**,
  unless `nft_revalidate_connections` is enabled; see
  [Existing connections are not cut](#existing-connections-are-not-cut).

- **Other tables still apply.** nftables evaluates every table attached
  to a hook. An `accept` in this table does not override a `drop` in
  another table (for example from Docker or libvirt), and vice versa.
- **Do not combine with tools that flush the rule set.** UFW, firewalld
  and `/etc/nftables.conf` with `flush ruleset` (the Ubuntu default,
  loaded by `nftables.service`) remove the managed tables when they
  reload. The boot service runs after `nftables.service` for that reason.
- **The forward policy is `drop`** by default, which blocks container
  and VM traffic on Docker or libvirt hosts. Set `nft_forward_policy:
  accept` there, or declare forward rules.
- **Runtime set contents are lost on a switch**: elements added by rules
  at runtime (dynamic sets) or by hand belong to the old table.
- **The connectivity check needs the playbook to reach the host
  directly**: with `ansible_connection: local` it always passes.
