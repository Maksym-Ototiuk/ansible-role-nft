# -*- coding: utf-8 -*-
"""Render the declared firewall into the body of an nftables table.

``nft_render`` turns the effective configuration (ip_groups,
service_groups, pair_groups, rules, nat) into the text that goes between
``table inet <name> {`` and ``}``. The text is deterministic: the same
input always gives the same text, so its hash identifies the rule set
(see README, "Table hash").

Only the Python standard library is used.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import ipaddress
import re
from itertools import product

from ansible.errors import AnsibleFilterError

NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,40}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9_.:@+*-]{1,15}$")
LIMIT_RE = re.compile(r"^\d+/(second|minute|hour|day)( burst \d+ packets)?$")
CT_STATES = ("new", "established", "related", "invalid", "untracked")
PORT_PROTOS = ("tcp", "udp", "sctp", "dccp", "udplite")
L4_PROTOS = PORT_PROTOS + ("icmp", "icmpv6", "ipv6-icmp", "esp", "ah", "gre", "igmp")
ACTIONS = ("accept", "drop", "reject")
POLICIES = ("accept", "drop")
NAT_TYPES = ("masquerade", "snat", "dnat", "redirect")
FAMILY = {4: "ip", 6: "ip6"}
SUFFIX = {4: "v4", 6: "v6"}

RULE_KEYS = {
    "chain", "action", "src", "dst", "iif", "oif", "proto", "sport", "dport",
    "service", "src_pair", "dst_pair", "ct_state", "log", "limit", "raw",
    "comment", "enabled",
}
NAT_KEYS = {
    "type", "src", "dst", "iif", "oif", "proto", "sport", "dport", "service",
    "src_pair", "dst_pair", "to", "log", "raw", "comment", "enabled",
}
TOP_KEYS = {"ip_groups", "service_groups", "pair_groups", "rules", "nat"}

# Chains in the order they are written; (type, hook, priority).
FILTER_CHAINS = (
    ("input", "filter", "input", "filter"),
    ("forward", "filter", "forward", "filter"),
    ("output", "filter", "output", "filter"),
)
NAT_CHAINS = (
    ("prerouting", "nat", "prerouting", "dstnat"),
    ("postrouting", "nat", "postrouting", "srcnat"),
)
# Chains where the incoming / outgoing interface is not known.
NO_IIF = ("output", "postrouting")
NO_OIF = ("input", "prerouting")

ND_TYPES = "nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert"

# Placeholder for the conntrack mark of the table (connection
# revalidation). The mark is derived from the hash of the rendered text,
# so the text is rendered with this placeholder, hashed, and then the
# placeholder is replaced (see tasks/manage.yml).
MARK = "__NB_NFT_MARK__"


def _fail(msg):
    raise AnsibleFilterError("nft_render: " + msg)


def _as_list(value):
    if value is None or value == "":
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _truthy(value):
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "yes", "on", "1")


def _check_name(kind, name):
    if not NAME_RE.match(str(name)):
        _fail("%s name %r: use letters, digits and _, starting with a letter" % (kind, name))


def _quoted(where, text):
    text = str(text)
    if '"' in text or "\n" in text:
        _fail("%s: double quotes and newlines are not allowed: %r" % (where, text))
    return '"%s"' % text


def _anon(items):
    """One item as is, several as an anonymous set."""
    return items[0] if len(items) == 1 else "{ %s }" % ", ".join(items)


# --------------------------------------------------------------------------
# Values


def _port(where, value):
    """80, "80", "60000-61000" or "60000:61000" -> "80" / "60000-61000"."""
    text = str(value).strip().replace(":", "-")
    match = re.match(r"^(\d+)(?:-(\d+))?$", text)
    if not match:
        _fail("%s: invalid port %r (use 80 or 60000-61000)" % (where, value))
    low = int(match.group(1))
    high = int(match.group(2)) if match.group(2) else low
    if not 0 < low <= high <= 65535:
        _fail("%s: invalid port %r" % (where, value))
    return str(low) if low == high else "%d-%d" % (low, high)


def _address(value):
    """Parse an address, network or range; return (version, text, sort key) or None."""
    text = str(value).strip()
    try:
        if "-" in text:
            first, last = (ipaddress.ip_address(p.strip()) for p in text.split("-", 1))
            if first.version != last.version or first > last:
                return None
            return first.version, "%s-%s" % (first, last), (first.version, int(first), int(last))
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    if net.prefixlen == net.max_prefixlen:
        out = str(net.network_address)
    else:
        out = str(net)
    return net.version, out, (net.version, int(net.network_address), int(net.broadcast_address))


def _sorted_unique(items):
    """items: [(sort_key, text)] -> [text], sorted and without duplicates."""
    seen = {}
    for key, text in items:
        seen.setdefault(text, key)
    return [text for text, _ in sorted(seen.items(), key=lambda kv: (kv[1], kv[0]))]


# --------------------------------------------------------------------------
# Groups (named sets)


class Groups(object):
    def __init__(self, config):
        self.ip = {}       # name -> {4: [elements], 6: [elements]}
        self.service = {}  # name -> [elements]
        self.pair = {}     # name -> {4: [elements], 6: [elements]}
        self._parse_ip(config.get("ip_groups") or {})
        self._parse_service(config.get("service_groups") or {})
        self._parse_pair(config.get("pair_groups") or {})

    def _parse_ip(self, groups):
        for name, entries in groups.items():
            _check_name("ip group", name)
            by_family = {4: [], 6: []}
            for entry in _as_list(entries):
                parsed = _address(entry)
                if parsed is None:
                    _fail("ip group %s: invalid address %r" % (name, entry))
                version, text, key = parsed
                by_family[version].append((key, text))
            self.ip[name] = dict((v, _sorted_unique(e)) for v, e in by_family.items())

    def _parse_service(self, groups):
        for name, entries in groups.items():
            _check_name("service group", name)
            items = []
            for entry in _as_list(entries):
                items.extend(_service_elements("service group %s" % name, entry))
            self.service[name] = _sorted_unique(items)

    def _parse_pair(self, groups):
        for name, entries in groups.items():
            _check_name("pair group", name)
            where = "pair group %s" % name
            by_family = {4: [], 6: []}
            for entry in _as_list(entries):
                if isinstance(entry, dict):
                    unknown = set(entry) - {"addr", "port"}
                    if unknown or "addr" not in entry or "port" not in entry:
                        _fail("%s: entries need exactly addr and port: %r" % (where, entry))
                    addr, ports = entry["addr"], _as_list(entry["port"])
                else:
                    parts = str(entry).split(" . ")
                    if len(parts) != 2:
                        _fail("%s: use 'ADDRESS . PORT' or {addr: ..., port: ...}: %r" % (where, entry))
                    addr, ports = parts[0], [parts[1]]
                parsed = _address(addr)
                if parsed is None:
                    _fail("%s: invalid address %r" % (where, addr))
                version, text, key = parsed
                if not ports:
                    _fail("%s: missing port in %r" % (where, entry))
                for port in ports:
                    port = _port(where, port)
                    by_family[version].append((key + (int(port.split("-")[0]),), "%s . %s" % (text, port)))
            self.pair[name] = dict((v, _sorted_unique(e)) for v, e in by_family.items())

    def render(self):
        out = []
        for name in sorted(self.ip):
            for version in (4, 6):
                if self.ip[name][version]:
                    out.append(_set_text("ip_%s_%s" % (name, SUFFIX[version]),
                                         "%s_addr" % ("ipv4" if version == 4 else "ipv6"),
                                         self.ip[name][version], auto_merge=True))
        for name in sorted(self.service):
            if self.service[name]:
                out.append(_set_text("svc_%s" % name, "inet_proto . inet_service", self.service[name]))
        for name in sorted(self.pair):
            for version in (4, 6):
                if self.pair[name][version]:
                    out.append(_set_text("pair_%s_%s" % (name, SUFFIX[version]),
                                         "%s_addr . inet_service" % ("ipv4" if version == 4 else "ipv6"),
                                         self.pair[name][version]))
        return out


def _service_elements(where, entry):
    """'tcp/80', '80/tcp', 'udp/60000-61000' or {proto, port} -> [(key, 'tcp . 80')]."""
    if isinstance(entry, dict):
        unknown = set(entry) - {"proto", "port"}
        if unknown or "proto" not in entry or "port" not in entry:
            _fail("%s: entries need exactly proto and port: %r" % (where, entry))
        protos, ports = _as_list(entry["proto"]), _as_list(entry["port"])
    else:
        left, sep, right = str(entry).partition("/")
        if not sep:
            _fail("%s: use 'tcp/80' or {proto: tcp, port: 80}: %r" % (where, entry))
        if re.match(r"^[\d:-]+$", left.strip()):
            left, right = right, left
        protos, ports = [left], [right]
    items = []
    for proto, port in product(protos, ports):
        proto = str(proto).strip().lower()
        if proto not in PORT_PROTOS:
            _fail("%s: protocol %r has no ports (use one of %s)" % (where, proto, ", ".join(PORT_PROTOS)))
        port = _port(where, port)
        items.append(((proto, int(port.split("-")[0])), "%s . %s" % (proto, port)))
    return items


def _set_text(name, set_type, elements, auto_merge=False):
    lines = ["\tset %s {" % name, "\t\ttype %s" % set_type, "\t\tflags interval"]
    if auto_merge:
        lines.append("\t\tauto-merge")
    lines.append("\t\telements = { %s }" % ", ".join(elements))
    lines.append("\t}")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Rules


class Rule(object):
    """Build the nft rule lines for one declared rule or NAT entry."""

    def __init__(self, name, spec, chain, groups, kind):
        self.name = name
        self.spec = spec
        self.chain = chain
        self.groups = groups
        self.where = "%s %s" % (kind, name)

    # -- address-like fields: return {version: [alternatives]} ------------

    def _addresses(self, field):
        values = _as_list(self.spec.get(field))
        if not values:
            return None
        literals = {4: [], 6: []}
        refs = {4: [], 6: []}
        for value in values:
            parsed = _address(value)
            if parsed is not None:
                literals[parsed[0]].append((parsed[2], parsed[1]))
                continue
            group = str(value).lstrip("@")
            if group not in self.groups.ip:
                _fail("%s: %s %r is neither an address nor an ip group" % (self.where, field, value))
            for version in (4, 6):
                if self.groups.ip[group][version]:
                    refs[version].append("@ip_%s_%s" % (group, SUFFIX[version]))
        result = {}
        for version in (4, 6):
            alts = []
            if literals[version]:
                alts.append(_anon(_sorted_unique(literals[version])))
            alts.extend(refs[version])
            result[version] = alts
        return result

    def _pairs(self, field):
        values = _as_list(self.spec.get(field))
        if not values:
            return None
        result = {4: [], 6: []}
        for value in values:
            group = str(value).lstrip("@")
            if group not in self.groups.pair:
                _fail("%s: %s %r is not a pair group" % (self.where, field, value))
            for version in (4, 6):
                if self.groups.pair[group][version]:
                    result[version].append("@pair_%s_%s" % (group, SUFFIX[version]))
        return result

    # -- protocol and ports --------------------------------------------

    def _protocols(self):
        protos = []
        for proto in _as_list(self.spec.get("proto")):
            proto = str(proto).strip().lower()
            if proto == "icmpv6":
                proto = "ipv6-icmp"
            if proto not in L4_PROTOS:
                _fail("%s: unknown proto %r" % (self.where, proto))
            if proto not in protos:
                protos.append(proto)
        return protos

    def _l4(self, needs_ports):
        """Return (proto match or None, port keyword such as 'tcp' or 'th')."""
        protos = self._protocols()
        if needs_ports:
            bad = [p for p in protos if p not in PORT_PROTOS]
            if bad:
                _fail("%s: ports need a protocol with ports, not %s" % (self.where, ", ".join(bad)))
            if len(protos) == 1:
                return None, protos[0]
            return "meta l4proto %s" % _anon(protos or ["tcp", "udp"]), "th"
        if protos:
            return "meta l4proto %s" % _anon(protos), None
        return None, None

    def _service(self):
        values = _as_list(self.spec.get("service"))
        if not values:
            return None
        if self.spec.get("proto") not in (None, "") or self.spec.get("dport") not in (None, ""):
            _fail("%s: service cannot be combined with proto or dport" % self.where)
        inline, alts = [], []
        for value in values:
            if isinstance(value, dict) or "/" in str(value):
                inline.extend(_service_elements(self.where, value))
                continue
            group = str(value).lstrip("@")
            if group not in self.groups.service:
                _fail("%s: service %r is not a service group (inline services look like tcp/80)" % (self.where, value))
            if self.groups.service[group]:
                alts.append("@svc_%s" % group)
        if inline:
            # Concatenations must be matched against a set, even for one element.
            alts.insert(0, "{ %s }" % ", ".join(_sorted_unique(inline)))
        return ["meta l4proto . th dport %s" % alt for alt in alts]

    # -- assembly ------------------------------------------------------

    def matches(self, nat_family=None, states=None):
        """All match strings for this rule; one rule line per string.

        states -- connection states to match instead of `ct_state`.
        """
        spec = self.spec
        head = []

        iif, oif = _as_list(spec.get("iif")), _as_list(spec.get("oif"))
        if iif and self.chain in NO_IIF:
            _fail("%s: iif cannot be used in the %s chain" % (self.where, self.chain))
        if oif and self.chain in NO_OIF:
            _fail("%s: oif cannot be used in the %s chain" % (self.where, self.chain))
        for keyword, names in (("iifname", iif), ("oifname", oif)):
            for name in names:
                if not IFACE_RE.match(str(name)):
                    _fail("%s: invalid interface name %r" % (self.where, name))
            if names:
                head.append("%s %s" % (keyword, _anon(['"%s"' % n for n in names])))

        if states is None:
            states = self.states()
        if states:
            head.append("ct state %s" % ",".join(states))

        src, dst = self._addresses("src"), self._addresses("dst")
        src_pair, dst_pair = self._pairs("src_pair"), self._pairs("dst_pair")
        services = self._service()

        dports = [_port(self.where, p) for p in _as_list(spec.get("dport"))]
        sports = [_port(self.where, p) for p in _as_list(spec.get("sport"))]
        to_port = getattr(self, "to_port", None)
        needs_ports = bool(dports or sports or src_pair or dst_pair or to_port)
        if services is not None:
            if sports or src_pair or dst_pair:
                _fail("%s: service cannot be combined with sport or pairs" % self.where)
            proto_match, port_kw = None, None
        else:
            proto_match, port_kw = self._l4(needs_ports)
        if proto_match:
            head.append(proto_match)

        tail = []
        if sports:
            tail.append("%s sport %s" % (port_kw, _anon(sports)))
        if dports:
            tail.append("%s dport %s" % (port_kw, _anon(dports)))

        # Variants per address family.
        families = [src, dst, src_pair, dst_pair]
        if all(f is None for f in families) and nat_family is None:
            variants = [""]
        else:
            variants = []
            for version in (4, 6):
                if nat_family is not None and version != nat_family:
                    continue
                fam = FAMILY[version]
                options = []
                for field, fmt in ((src, "%s saddr %s"), (dst, "%s daddr %s")):
                    if field is not None:
                        options.append([fmt % (fam, alt) for alt in field[version]])
                for field, keyword in ((src_pair, "saddr"), (dst_pair, "daddr")):
                    if field is not None:
                        options.append(["%s %s . %s dport %s" % (fam, keyword, port_kw, alt) for alt in field[version]])
                if any(len(o) == 0 for o in options):
                    continue  # nothing of this family is declared
                variants.extend(" ".join(combo) for combo in product(*options))

        result = []
        for variant, service in product(variants, services if services is not None else [None]):
            parts = head + ([variant] if variant else []) + tail + ([service] if service else [])
            result.append(" ".join(parts))
        return result

    def states(self):
        states = [str(s).strip().lower() for s in _as_list(self.spec.get("ct_state"))]
        for state in states:
            if state not in CT_STATES:
                _fail("%s: unknown ct_state %r" % (self.where, state))
        return states

    def statements(self, counters):
        spec = self.spec
        out = []
        raw = spec.get("raw")
        if raw not in (None, ""):
            out.append(str(raw).strip())
        limit = spec.get("limit")
        if limit not in (None, ""):
            if not LIMIT_RE.match(str(limit).strip()):
                _fail("%s: limit must look like 10/second or 10/minute burst 5 packets: %r" % (self.where, limit))
            out.append("limit rate %s" % str(limit).strip())
        log = spec.get("log")
        if log not in (None, "", False):
            prefix = "nb-nft %s: " % self.name if _truthy(log) else str(log)
            out.append("log prefix %s" % _quoted("%s: log" % self.where, prefix))
        if counters:
            out.append("counter")
        return out

    def comment(self):
        text = self.spec.get("comment")
        text = "%s (%s)" % (text, self.name) if text not in (None, "") else str(self.name)
        if len(text) > 128:
            _fail("%s: comment is longer than 128 characters: %r" % (self.where, text))
        return "comment %s" % _quoted("%s: comment" % self.where, text)


def _enabled(spec):
    return spec.get("enabled") is None or _truthy(spec.get("enabled"))


def _filter_rule(name, spec, groups, counters, revalidate=False):
    unknown = set(spec) - RULE_KEYS
    if unknown:
        _fail("rule %s: unknown fields %s" % (name, ", ".join(sorted(unknown))))
    chain = str(spec.get("chain", "input")).lower()
    if chain not in ("input", "forward", "output"):
        _fail("rule %s: chain must be input, forward or output, not %r" % (name, chain))
    action = str(spec.get("action", "accept")).lower()
    if action not in ACTIONS:
        _fail("rule %s: action must be one of %s, not %r" % (name, ", ".join(ACTIONS), action))
    rule = Rule(name, spec, chain, groups, "rule")
    if not revalidate or action != "accept":
        matches = rule.matches()
        tail = rule.statements(counters) + [action, rule.comment()]
        if not matches:
            return chain, ["# %s: skipped, its groups have no entries of a matching address family" % name]
        return chain, [" ".join(([m] if m else []) + tail) for m in matches]

    # Connection revalidation: an accept rule marks the connection as
    # checked by this table. Existing connections reach the rules once
    # after a switch (see _base_rules), as `established`.
    verdict = ["ct mark set %s" % MARK, "accept", rule.comment()]
    states = rule.states()
    lines = []
    if spec.get("limit") not in (None, "") or spec.get("log") not in (None, "", False):
        # Check existing connections without the limit and the log, so that
        # a switch neither exceeds the limit nor logs every connection.
        raw = spec.get("raw")
        extra = ([str(raw).strip()] if raw not in (None, "") else []) + (["counter"] if counters else [])
        for match in rule.matches(states=["established"]):
            lines.append(" ".join([match] + extra + verdict))
    elif "new" in states and "established" not in states:
        states = states + ["established"]
    matches = rule.matches(states=states)
    if not matches:
        return chain, ["# %s: skipped, its groups have no entries of a matching address family" % name]
    tail = rule.statements(counters) + verdict
    return chain, lines + [" ".join(([m] if m else []) + tail) for m in matches]


def _nat_target(name, spec):
    """Parse `to` -> (version or None, address or None, port or None)."""
    where = "nat %s" % name
    nat_type = spec["type"]
    to = spec.get("to")
    if nat_type == "masquerade":
        if to not in (None, ""):
            _fail("%s: masquerade does not take `to`" % where)
        return None, None, None
    if nat_type == "redirect":
        if to in (None, ""):
            return None, None, None
        return None, None, _port(where, str(to).lstrip(":"))
    if to in (None, ""):
        _fail("%s: %s needs `to`" % (where, nat_type))
    text = str(to).strip()
    port = None
    match = re.match(r"^\[([^\]]+)\](?::(.+))?$", text)
    if match:  # [2001:db8::1]:80
        text, port = match.group(1), match.group(2)
    elif text.count(":") == 1:  # 192.0.2.1:80
        text, port = text.split(":")
    parsed = _address(text)
    if parsed is None or "/" in parsed[1]:
        _fail("%s: invalid `to` %r (use 192.0.2.1, 192.0.2.1:80 or [2001:db8::1]:80)" % (where, to))
    return parsed[0], parsed[1], (_port(where, port) if port else None)


def _nat_rule(name, spec, groups, counters):
    unknown = set(spec) - NAT_KEYS
    if unknown:
        _fail("nat %s: unknown fields %s" % (name, ", ".join(sorted(unknown))))
    nat_type = str(spec.get("type", "")).lower()
    if nat_type not in NAT_TYPES:
        _fail("nat %s: type must be one of %s, not %r" % (name, ", ".join(NAT_TYPES), spec.get("type")))
    spec = dict(spec, type=nat_type)
    chain = "postrouting" if nat_type in ("masquerade", "snat") else "prerouting"
    version, address, port = _nat_target(name, spec)
    rule = Rule(name, spec, chain, groups, "nat")
    rule.to_port = port
    matches = rule.matches(nat_family=version)
    if nat_type in ("snat", "dnat"):
        target = address
        if port:
            target = ("%s:%s" if version == 4 else "[%s]:%s") % (address, port)
        verdict = "%s %s to %s" % (nat_type, FAMILY[version], target)
    elif nat_type == "redirect":
        verdict = "redirect" + (" to :%s" % port if port else "")
    else:
        verdict = "masquerade"
    tail = rule.statements(counters) + [verdict, rule.comment()]
    if not matches:
        return chain, ["# %s: skipped, its groups have no entries of a matching address family" % name]
    return chain, [" ".join(([m] if m else []) + tail) for m in matches]


def _revalidation_rules(chain, policy):
    """Base rules that make existing connections pass the rules again.

    A connection already checked by this table carries its mark and is
    accepted at once; replies follow the decision on the original
    direction. Any other established packet goes through the declared
    rules: an accept rule marks the connection, otherwise it is reset at
    the end of the chain.
    """
    rules = [
        "ct state invalid drop",
        "ct state established,related ct mark %s accept" % MARK,
        "ct state related accept",
        "ct state established ct direction reply accept",
    ]
    if chain == "input":
        rules += ['iifname "lo" accept', "icmpv6 type { %s } accept" % ND_TYPES]
    if chain == "output":
        rules += ['oifname "lo" accept', "icmpv6 type { %s } accept" % ND_TYPES]
    return rules


def _revalidation_end(policy):
    if policy != "drop":
        return []
    return ['meta l4proto tcp ct state established reject with tcp reset comment "nb-nft: connection no longer allowed"']


def _base_rules(chain, policy):
    if chain == "input":
        return [
            "ct state established,related accept",
            "ct state invalid drop",
            'iifname "lo" accept',
            "icmpv6 type { %s } accept" % ND_TYPES,
        ]
    if chain == "forward":
        return ["ct state established,related accept", "ct state invalid drop"]
    if chain == "output" and policy != "accept":
        return [
            "ct state established,related accept",
            'oifname "lo" accept',
            "icmpv6 type { %s } accept" % ND_TYPES,
        ]
    return []


def nft_render(config, input_policy="drop", forward_policy="drop", output_policy="accept",
               base_rules=True, counters=True, revalidate=False):
    """Return the body of the table (without `table ... {` and `}`).

    With revalidate, the text contains the placeholder MARK, to be replaced
    with the conntrack mark of the table.
    """
    config = config or {}
    if not isinstance(config, dict):
        _fail("the configuration must be a dictionary")
    unknown = set(config) - TOP_KEYS
    if unknown:
        _fail("unknown top-level keys %s (expected %s)" % (", ".join(sorted(unknown)), ", ".join(sorted(TOP_KEYS))))
    policies = {"input": input_policy, "forward": forward_policy, "output": output_policy}
    for chain, policy in policies.items():
        if str(policy).lower() not in POLICIES:
            _fail("%s policy must be accept or drop, not %r" % (chain, policy))
        policies[chain] = str(policy).lower()

    revalidate = _truthy(revalidate)
    if revalidate and not _truthy(base_rules):
        _fail("connection revalidation needs the base rules (nft_base_rules: true)")

    groups = Groups(config)
    chains = dict((c[0], []) for c in FILTER_CHAINS + NAT_CHAINS)

    for name, spec in (config.get("rules") or {}).items():
        spec = spec or {}
        if not isinstance(spec, dict):
            _fail("rule %s must be a dictionary" % name)
        if _enabled(spec):
            chain, lines = _filter_rule(str(name), spec, groups, _truthy(counters), revalidate)
            chains[chain].extend(lines)

    for name, spec in (config.get("nat") or {}).items():
        spec = spec or {}
        if not isinstance(spec, dict):
            _fail("nat %s must be a dictionary" % name)
        if _enabled(spec):
            chain, lines = _nat_rule(str(name), spec, groups, _truthy(counters))
            chains[chain].extend(lines)

    blocks = groups.render()
    for name, ctype, hook, priority in FILTER_CHAINS:
        policy = policies[name]
        if revalidate and (name != "output" or policy != "accept"):
            lines = _revalidation_rules(name, policy) + chains[name] + _revalidation_end(policy)
        else:
            lines = (_base_rules(name, policy) if _truthy(base_rules) else []) + chains[name]
        blocks.append(_chain_text(name, ctype, hook, priority, policy, lines))
    for name, ctype, hook, priority in NAT_CHAINS:
        if chains[name]:
            blocks.append(_chain_text(name, ctype, hook, priority, "accept", chains[name]))
    return "\n".join(blocks) + "\n"


def _chain_text(name, ctype, hook, priority, policy, lines):
    out = ["\tchain %s {" % name, "\t\ttype %s hook %s priority %s; policy %s;" % (ctype, hook, priority, policy)]
    out.extend("\t\t" + line for line in lines)
    out.append("\t}")
    return "\n".join(out)


class FilterModule(object):
    def filters(self):
        return {"nft_render": nft_render}
