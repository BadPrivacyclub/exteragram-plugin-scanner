"""Matching of the threat intelligence database (plugscope-intel) against what was recorded for a plugin.

The app verifies the database signature and passes it with the job as /job/intel.json. Indicators are looked up in
the plugin sources, code compiled at runtime, strings recovered from DEX and native code, file activity, DNS names and
all network records; hashes in the plugin, its binaries and its decoded stages. Matches become intel.match events that
carry the campaign and a level derived from the campaign severity and the indicator confidence.
"""

import json
import os
import re

LEVELS = ("medium", "high", "critical")


class Intel:
    def __init__(self, data):
        self.version = data.get("version")
        self.campaigns = {c["id"]: c for c in data.get("campaigns") or []}
        self.indicators = [i for i in data.get("indicators") or [] if i.get("value")]
        self.hashes = {h["sha256"]: h for h in data.get("hashes") or []}
        allow = data.get("allowlist") or {}
        self.allow_hashes = {h["sha256"]: h for h in allow.get("hashes") or []}
        self.allow_hosts = {h["host"] for h in allow.get("hosts") or []}
        self.rules = [r for r in data.get("rules") or [] if str(r.get("id", "")).startswith("intel_")]
        self._patterns = {}

    @classmethod
    def load(cls, path):
        if not os.path.isfile(path):
            return None
        try:
            with open(path, "r", encoding="utf-8") as f:
                return cls(json.load(f))
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def level(self, indicator):
        severity = self.campaigns.get(indicator.get("campaign"), {}).get("severity", "suspicious")
        strong = indicator.get("confidence") == "high" and indicator.get("status") not in ("inactive", "sinkholed")
        if severity == "malicious":
            return "critical" if strong else "high"
        if severity == "suspicious":
            return "high" if strong else "medium"
        return "medium"

    def allowed_host(self, host):
        host = (host or "").lower().rstrip(".")
        return any(host == h or host.endswith("." + h) for h in self.allow_hosts)

    def _pattern(self, indicator):
        key = (indicator["type"], indicator["value"])
        if key not in self._patterns:
            kind, value = key
            v = re.escape(value)
            if kind in ("domain", "ip"):
                p = rf"(?<![\w.-]){v}(?![\w-])"
            elif kind == "github_account":
                p = rf"github(?:usercontent)?\.com/{v}(?![\w-])"
            elif kind == "telegram_channel":
                p = rf"t(?:elegram)?\.me/(?:s/)?{v}(?!\w)"
            else:
                p = v
            self._patterns[key] = re.compile(p, re.I if kind in ("domain", "github_account", "telegram_channel", "url") else 0)
        return self._patterns[key]

    def match(self, texts, network_texts, hosts, file_paths, hashes):
        """texts: [(where, text)]; network_texts: [str] (URLs, request lines, headers, bodies); hosts: DNS names and
        addresses; file_paths: paths the plugin touched; hashes: {sha256: where}. Returns intel.match events."""
        events, seen = [], set()
        hosts = {h.lower().rstrip(".") for h in hosts if h}
        joined_net = "\n".join(network_texts)
        for ind in self.indicators:
            kind, value = ind["type"], ind["value"]
            where = None
            if kind == "sha256":
                where = hashes.get(value.lower())
            elif kind == "file_path":
                where = next((f"file {p}" for p in file_paths if p.endswith("/" + value) or ("/" + value + "/") in p), None)
            else:
                pattern = self._pattern(ind)
                if kind in ("domain", "ip") and (value.lower() in hosts or any(h.endswith("." + value.lower()) for h in hosts)):
                    where = "network"
                elif pattern.search(joined_net):
                    where = "network"
                else:
                    where = next((w for w, text in texts if text and pattern.search(text)), None)
            if where is None or (kind, value) in seen:
                continue
            seen.add((kind, value))
            campaign = self.campaigns.get(ind.get("campaign"), {})
            events.append({"kind": "intel.match", "target": value, "type": kind, "role": ind.get("role"),
                           "campaign": ind.get("campaign"), "campaign_name": (campaign.get("name") or {}).get("en"),
                           "level": self.level(ind), "where": where})
        for sha, where in hashes.items():
            known = self.hashes.get(sha)
            if known:
                events.append({"kind": "intel.known_sample", "target": known.get("name") or sha[:16], "sha256": sha,
                               "campaign": known.get("campaign"), "verdict": known.get("verdict"),
                               "level": "critical" if known.get("verdict") == "dangerous" else "high", "where": where})
        return events

    def campaigns_for(self, events):
        """Campaign summaries for the report, with the indicators that matched."""
        out = {}
        for e in events:
            cid = e.get("campaign")
            if e.get("kind") not in ("intel.match", "intel.known_sample") or not cid or cid not in self.campaigns:
                continue
            c = self.campaigns[cid]
            entry = out.setdefault(cid, {"id": cid, "name": c.get("name"), "description": c.get("description"),
                                         "severity": c.get("severity"), "last_seen": c.get("last_seen"),
                                         "techniques": c.get("techniques") or [], "matches": []})
            label = "sample hash" if e["kind"] == "intel.known_sample" else f"{e['type']} {e['target']}"
            if label not in entry["matches"]:
                entry["matches"].append(label)
        return list(out.values())
