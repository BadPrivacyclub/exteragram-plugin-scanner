"""Declarative rule engine: evaluates YAML rules against static facts and recorded behaviour.

A rule's `match` block is a conjunction of matchers:

  static:  call / import / attr / string / source / entropy / blob / meta / parse_error
  dynamic: event: {kind, where, not_where, min_count}
  logic:   all: [rule ids], any: [rule ids], not: rule id

Every matcher yields evidence; a rule fires when all of its matchers yield something.
"""

import fnmatch
import re

import yaml

SEVERITY_WEIGHT = {"info": 0, "low": 1, "medium": 4, "high": 12, "critical": 40}
SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
MAX_EVIDENCE = 6


def load(path):
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return normalize(data.get("rules", []))


def normalize(rules):
    """Validates rule dicts (from a file or the threat database) and fills defaults."""
    rules = [r for r in rules if r.get("enabled", True)]
    ids = set()
    for rule in rules:
        if "id" not in rule or "match" not in rule:
            raise ValueError(f"rule without id or match: {rule}")
        if rule["id"] in ids:
            raise ValueError(f"duplicate rule id {rule['id']}")
        ids.add(rule["id"])
        rule.setdefault("severity", "info")
        rule.setdefault("category", "other")
    return rules


def _event_value(event, field):
    value = event
    for part in field.split("."):
        if isinstance(value, dict):
            value = value.get(part)
        else:
            return None
    return value


def _text(value):
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return " ".join(_text(v) for v in value)
    if isinstance(value, dict):
        return " ".join(f"{k}={_text(v)}" for k, v in value.items())
    return str(value)


class Evaluator:
    def __init__(self, rules, facts, events):
        self.rules = {r["id"]: r for r in rules}
        self.order = [r["id"] for r in rules]
        self.facts = facts
        self.events = events
        self.results = {}
        self.stack = set()

    def run(self):
        findings = []
        for rule_id in self.order:
            evidence = self.evaluate(rule_id)
            rule = self.rules[rule_id]
            if evidence and not rule.get("hidden"):
                findings.append({
                    "id": rule_id, "title": rule.get("title", rule_id), "title_en": rule.get("title_en"),
                    "severity": rule["severity"], "category": rule["category"], "description": rule.get("description"),
                    "description_en": rule.get("description_en"), "kind": rule.get("kind", "behaviour"),
                    "count": len(evidence), "evidence": evidence[:MAX_EVIDENCE],
                })
        findings.sort(key=lambda f: -SEVERITY_ORDER.index(f["severity"]))
        return findings

    def evaluate(self, rule_id):
        if rule_id in self.results:
            return self.results[rule_id]
        if rule_id in self.stack or rule_id not in self.rules:
            return []
        self.stack.add(rule_id)
        try:
            evidence = self._match(self.rules[rule_id]["match"])
        except re.error as e:
            evidence = []
            self.rules[rule_id]["error"] = str(e)
        self.stack.discard(rule_id)
        self.results[rule_id] = evidence
        return evidence

    def _match(self, block):
        collected = []
        for key, spec in block.items():
            hits = self._matcher(key, spec)
            if not hits:
                return []
            collected.extend(hits)
        return collected

    def _matcher(self, key, spec):
        f = self.facts
        if key == "call":
            if isinstance(spec, dict):
                return f.match_call(spec["names"], spec.get("nonliteral", False), spec.get("first_arg"))
            return f.match_call(spec)
        if key == "import":
            return f.match_import(spec)
        if key == "attr":
            return f.match_attr(spec)
        if key == "string":
            return f.match_string(spec)
        if key == "source":
            return f.match_source(spec)
        if key == "entropy":
            return f.match_entropy(spec.get("min_length", 200), spec.get("min_entropy", 5.0))
        if key == "blob":
            return f.match_blob(spec["kinds"], spec.get("min_length", 200))
        if key == "meta":
            return f.match_meta(spec)
        if key == "parse_error":
            return f.match_parse_error() if spec else []
        if key == "event":
            return self._match_events(spec)
        if key == "all":
            parts = [self.evaluate(r) for r in spec]
            return [e for p in parts for e in p[:2]] if all(parts) else []
        if key == "any":
            return [e for r in spec for e in self.evaluate(r)[:3]]
        if key == "not":
            return [] if self.evaluate(spec) else [{"note": f"no {spec}"}]
        raise ValueError(f"unknown matcher {key}")

    def _match_events(self, spec):
        kinds = spec["kind"] if isinstance(spec["kind"], list) else [spec["kind"]]
        where = {k: re.compile(v, re.I) for k, v in (spec.get("where") or {}).items()}
        not_where = {k: re.compile(v, re.I) for k, v in (spec.get("not_where") or {}).items()}
        hits = []
        for event in self.events:
            kind = event.get("kind", "")
            if not any(fnmatch.fnmatchcase(kind, k) for k in kinds):
                continue
            if any(not rx.search(_text(_event_value(event, field))) for field, rx in where.items()):
                continue
            if any(rx.search(_text(_event_value(event, field))) for field, rx in not_where.items()):
                continue
            hits.append(event_evidence(event))
        if len(hits) < spec.get("min_count", 1):
            return []
        return hits


def event_evidence(event):
    keep = {k: v for k, v in event.items() if k not in ("t", "source") and v not in (None, "", [], {})}
    text = _text({k: v for k, v in keep.items() if k not in ("kind", "phase", "site")})
    return {"event": event.get("kind"), "site": event.get("site"), "phase": event.get("phase"), "detail": text[:300]}


def verdict(findings):
    """Behaviour decides the label. Capabilities (what static code could do: DEX touching Telegram internals,
    network APIs, embedded binaries) stay at "caution" unless observed behaviour of high severity backs them up,
    so a library-style plugin that never misbehaved in the sandbox is not called suspicious."""
    def index(f):
        return SEVERITY_ORDER.index(f["severity"])

    behaviour = [f for f in findings if f.get("kind", "behaviour") != "capability"]
    capability = [f for f in findings if f.get("kind") == "capability"]
    behaviour_top = max(map(index, behaviour), default=0)
    corroborated = behaviour_top >= SEVERITY_ORDER.index("high")
    capability_top = max(map(index, capability), default=0)
    top = max(behaviour_top, capability_top if corroborated else min(capability_top, SEVERITY_ORDER.index("medium")))
    weight = sum(SEVERITY_WEIGHT[f["severity"]] for f in behaviour)
    weight += sum(SEVERITY_WEIGHT[f["severity"]] // (1 if corroborated else 4) for f in capability)
    label = {4: "dangerous", 3: "suspicious", 2: "caution"}.get(top, "clean")
    return label, min(100, weight)
