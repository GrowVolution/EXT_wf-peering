from datetime import datetime, timedelta

from wf_peering.protocol import fallback, network

RESEND = 10
STEP_DOWN_GRACE = 2
HISTORY = 10


def _ts(moment: datetime) -> str:
    return network.now_ts(moment)


def _seconds(now: datetime, ts: str) -> float:
    return (now - network.parse_ts(ts)).total_seconds()


class Coordinator:
    def __init__(self, signer, genesis: dict):
        self.signer = signer
        self.own = signer.fingerprint
        self.genesis = genesis
        self.net = network.network_id(genesis)
        self.primary = genesis["primary"]["node"]
        self.config = { "policy": None, "fallback": None, "last": None, "roster": [], "active": [], "aligned_at": None }
        self.outage: dict | None = None
        self.sealing: dict | None = None
        self.records: dict[str, dict] = {}
        self.delivered: dict[str, list] = {}
        self.history: list = []
        self.stats: dict = { "peers": 0, "apps": 0, "cpu": None, "ram": None, "uptime": 0, "available": True }
        self.started: datetime | None = None

    def _sign(self, context: str, body: dict, now: datetime) -> dict:
        obj = network.sign(self.signer, context, dict(body, net=self.net, ts=_ts(now)))
        self.records[network.object_id(obj)] = obj
        return obj

    def _excluded(self) -> list:
        return list(self.outage["excluded"]) if self.outage else []

    def _roster(self) -> list:
        excluded = set(self._excluded())
        return [node for node in self.config["roster"] if node not in excluded]

    def _others(self, *skip: str) -> list:
        return [node for node in self._roster() if node != self.own and node not in skip]

    def _round(self, n: int | None = None) -> dict:
        return { "anchor": self.outage["anchor"], "n": n or self.outage["n"] }

    def _of(self, context: str, n: int | None = None) -> list:
        wanted = self._round(n) if self.outage else None
        return [(identifier, obj) for identifier, obj in self.records.items()
                if obj["t"] == context and wanted is not None and obj["body"]["round"] == wanted]

    def _statements(self, n: int | None = None) -> dict:
        chosen = {}
        for identifier, obj in sorted(self._of(network.STATS_CONTEXT, n), key=lambda row: (row[1]["body"]["ts"], row[0])):
            chosen.setdefault(obj["body"]["by"], (identifier, obj))
        return chosen

    def _eligible(self) -> dict:
        roster = self._roster()
        expected = {"size": len(roster), "digest": fallback.roster_digest(roster)}
        return {node: row for node, row in self._statements().items()
                if node in roster and row[1]["body"]["roster"] == expected
                and row[1]["body"]["excluded"] == self._excluded()
                and row[1]["body"]["policy"] == self.config["policy"]["id"]}

    def _send(self, objects: list, nodes: list) -> list:
        return [("send", objects, sorted(set(nodes)))] if objects and nodes else []

    def _open(self, tick: dict, now: datetime) -> list:
        self.outage = { "anchor": network.object_id(tick), "last": tick, "detected_at": _ts(now), "n": 0,
                        "opened_at": _ts(now), "excluded": [], "state": "electing", "winner": None,
                        "decided_at": None, "claim": None, "fallback": None, "heard": None, "since": None,
                        "pending": None, "rejected": [], "statements": {}, "resent": None }
        return self._enter(1, now)

    def _enter(self, n: int, now: datetime) -> list:
        outage = self.outage
        outage.update(n=n, opened_at=_ts(now), state="electing", winner=None, decided_at=None, claim=None,
                      fallback=None, heard=None, since=None, pending=None, resent=_ts(now))
        if self.own in outage["excluded"] or self.own not in self.config["roster"]: return []
        roster = self._roster()
        policy = self.config["policy"]
        statement = self._sign(network.STATS_CONTEXT, {
            "round": self._round(n), "last": outage["last"], "policy": policy["id"],
            "roster": { "size": len(roster), "digest": fallback.roster_digest(roster) }, "stats": dict(self.stats),
            "excluded": sorted(outage["excluded"]), "detected_at": _ts(now)
        }, now)
        identifier = network.object_id(statement)
        outage["statements"][str(n)] = identifier
        self.delivered[identifier] = [self.own]
        return [("record", statement)] + self._send([statement], self._others()) + self._decide(now)

    def _decide(self, now: datetime) -> list:
        outage = self.outage
        if outage is None or outage["state"] not in ("electing", "isolated"): return []
        own = outage["statements"].get(str(outage["n"]))
        if own is None: return []
        roster = self._roster()
        statements = self._eligible()
        present = [node for node in roster if node in statements and node in self.delivered.get(own, [])]
        deadline = _seconds(now, outage["opened_at"]) >= self.config["fallback"]["collect"]
        decision, excluded = fallback.advance(self.config["roster"], outage["excluded"], present)
        if decision != "elect":
            if not deadline: return []
            if decision == "exclude" and self.own in present \
                    and len(excluded) <= network.MAX_ROUNDS and outage["n"] < network.MAX_ROUNDS:
                outage["excluded"] = excluded
                return self._enter(outage["n"] + 1, now)
            outage["state"] = "isolated"
            return []
        bodies = [obj["body"] for _, obj in statements.values()]
        winner, value = fallback.elect(bodies, outage["excluded"])
        if winner is None:
            outage["state"] = "isolated"
            return []
        outage.update(winner=winner, decided_at=_ts(now))
        if winner == self.own: return self._claim(statements, value, now)
        outage.update(state="following", fallback=winner, heard=_ts(now))
        known = [(identifier, obj) for identifier, obj in self._of(network.FALLBACK_CONTEXT)
                 if obj["body"]["by"] == winner]
        return self._consider(known[0][0], known[0][1], now) if known else []

    def _claim(self, statements: dict, value: int, now: datetime) -> list:
        outage = self.outage
        earlier = [obj for _, obj in self._of(network.FALLBACK_CONTEXT) if obj["body"]["by"] == self.own]
        claim = earlier[0] if earlier else self._sign(network.FALLBACK_CONTEXT, {
            "round": self._round(), "policy": self.config["policy"]["id"],
            "statements": sorted(identifier for identifier, _ in statements.values()),
            "excluded": sorted(outage["excluded"]), "score": value, "interval": outage["last"]["body"]["interval"]
        }, now)
        outage.update(state="fallback", fallback=self.own, claim=network.object_id(claim), since=_ts(now),
                      heard=_ts(now))
        attached = [self.records[identifier] for identifier in claim["body"]["statements"] if identifier in self.records]
        return [("record", claim), ("start",)] + self._send([claim] + attached, self._others())

    def _consider(self, identifier: str, obj: dict, now: datetime) -> list:
        outage, body = self.outage, obj["body"]
        signer = body["by"]
        if outage["state"] == "rejecting" or signer in outage["excluded"] or signer not in self._roster(): return []
        if outage["claim"] == identifier: return []
        if outage["state"] in ("following", "fallback") and outage["claim"] is not None and outage["fallback"] == signer:
            return self._reject("EQUIVOCATION", signer, outage["claim"], obj, now)
        if body["policy"] != self.config["policy"]["id"] or body["interval"] != outage["last"]["body"]["interval"] \
                or body["excluded"] != sorted(outage["excluded"]):
            return self._reject("CONFIG_DEVIATION", signer, identifier, obj, now)
        statements = self._eligible()
        if len(statements) != len(self._roster()): return []
        expected = sorted(identifier for identifier, _ in statements.values())
        own = outage["statements"].get(str(outage["n"]))
        if self.own not in outage["excluded"] and (not own or not set(self._roster()) <= set(self.delivered.get(own, []))):
            return []
        bodies = [item["body"] for _, item in statements.values()]
        if body["statements"] != expected or fallback.elect(bodies, outage["excluded"]) != (signer, body["score"]):
            return self._reject("NOT_ELECTED", signer, identifier, obj, now)
        actions = []
        if outage["state"] == "fallback": actions += self._step_down("SUPERSEDED", now)
        outage.update(state="following", fallback=signer, winner=signer, claim=identifier, heard=_ts(now),
                      since=body["ts"], pending=None, decided_at=outage["decided_at"] or _ts(now))
        return actions + [("follow", signer)]

    def _step_down(self, reason: str, now: datetime) -> list:
        outage = self.outage
        incident = self._sign(network.INCIDENT_CONTEXT, {
            "kind": "stepped-down", "round": self._round(), "subject": self.own, "claim": outage["claim"],
            "reason": reason, "evidence": None, "detected_at": _ts(now)
        }, now)
        outage.update(state="following", fallback=None, claim=None)
        return [("stop",), ("record", incident)] + self._send([incident], self._others())

    def _reject(self, reason: str, subject: str, claim: str | None, evidence: dict | None, now: datetime) -> list:
        outage = self.outage
        mark = f"{outage['n']}:{subject}"
        if mark in outage["rejected"]: return []
        outage["rejected"].append(mark)
        incident = self._sign(network.INCIDENT_CONTEXT, {
            "kind": "rejected", "round": self._round(), "subject": subject, "claim": claim, "reason": reason,
            "evidence": evidence, "detected_at": _ts(now)
        }, now)
        actions = [("record", incident)] + self._send([incident], self._others())
        if subject == outage["fallback"] or subject == outage["winner"]:
            outage.update(state="rejecting")
            actions.append(("follow", None))
        return actions + self._tally(outage["n"], subject, now)

    def _tally(self, n: int, subject: str, now: datetime) -> list:
        outage = self.outage
        if outage is None or n != outage["n"] or subject in outage["excluded"]: return []
        rejecters = { obj["body"]["by"] for _, obj in self._of(network.INCIDENT_CONTEXT, n)
                      if obj["body"]["kind"] == "rejected" and obj["body"]["subject"] == subject
                      and obj["body"]["by"] != subject }
        participants = set(self._roster()) - {subject}
        if subject != outage["winner"]: return []
        if len(rejecters & participants) < fallback.quorum(len(participants)): return []
        actions = []
        if outage["state"] == "fallback" and outage["fallback"] == self.own == subject:
            actions += self._step_down("REJECTED", now)
        outage["excluded"] = sorted(set(outage["excluded"]) | { subject })
        if n >= network.MAX_ROUNDS:
            outage["state"] = "isolated"
            return actions
        return actions + [("follow", None)] + self._enter(n + 1, now)

    def _returned(self, tick: dict, now: datetime) -> list:
        outage = self.outage
        actions = []
        if outage["state"] == "fallback": actions += self._step_down("PRIMARY_RETURNED", now)
        incident = self._sign(network.INCIDENT_CONTEXT, {
            "kind": "returned", "round": self._round(), "subject": self.primary, "claim": outage["claim"],
            "reason": "PRIMARY_TICK", "evidence": tick, "detected_at": _ts(now)
        }, now)
        actions += [("record", incident), ("follow", None)]
        seal = self.config["fallback"]["seal"]
        self.sealing = { "anchor": outage["anchor"], "returned_at": tick["body"]["ts"], "detected_at": _ts(now),
                         "deadline": _ts(now + timedelta(seconds=seal)), "fallbacks": self._fallbacks(),
                         "reported": False, "refused": [] }
        self.history = (self.history + [self.summary()])[-HISTORY:]
        self.outage = None
        self.config["last"] = tick
        return actions

    def _fallbacks(self) -> list:
        anchor = self.outage["anchor"]
        return sorted({ obj["body"]["by"] for obj in self.records.values()
                        if obj["t"] == network.FALLBACK_CONTEXT and obj["body"]["round"]["anchor"] == anchor })

    def _relay(self, obj: dict, sender: str | None) -> list:
        return self._send([obj], [node for node in self._others(obj["body"]["by"]) if node != sender])

    def align(self, policy: dict, roster: list, active: list, now: datetime):
        if self.outage is not None: return
        self.config.update(policy={ "id": policy.get("id") or network.ZERO,
                                    "values": { key: policy.get(key) for key in (
                                        "inactive_days", "attest_max_age", "min_groups", "references", "fallback") } },
                           fallback=policy.get("fallback"), roster=sorted(set(roster) - { self.primary }),
                           active=sorted(set(active)), aligned_at=_ts(now))

    def primary_tick(self, tick: dict, now: datetime) -> list:
        body = tick["body"]
        last = self.config["last"]
        if last is None or fallback.newer(body, last["body"]): self.config["last"] = tick
        if self.outage is not None and fallback.newer(body, self.outage["last"]["body"]): return self._returned(tick, now)
        return []

    def check(self, now: datetime, anchored=frozenset()) -> list:
        if self.started is None: self.started = now
        if self.outage is None:
            actions = []
            sealing = self.sealing
            if sealing is not None and not sealing["reported"] and now >= network.parse_ts(sealing["deadline"]):
                records = [identifier for identifier, obj in self.records.items()
                           if obj["t"] in network.RECORD_CONTEXTS and obj["body"]["round"]["anchor"] == sealing["anchor"]]
                missing = [identifier for identifier in records if identifier not in anchored]
                sealing["reported"] = True
                if missing:
                    incident = self._sign(network.INCIDENT_CONTEXT, {
                        "kind": "withheld", "round": { "anchor": sealing["anchor"], "n": 1 }, "subject": self.primary,
                        "claim": None, "reason": "RECORDS_WITHHELD", "evidence": None, "detected_at": _ts(now)
                    }, now)
                    actions += [("record", incident)]
                else: self.sealing = None
            last, settings = self.config["last"], self.config["fallback"]
            if self.own == self.primary or self.own not in self.config["roster"] or last is None or settings is None:
                return actions
            silent = min(_seconds(now, last["body"]["ts"]), (now - self.started).total_seconds())
            if silent > settings["after"]: actions += self._open(last, now)
            return actions
        outage, settings = self.outage, self.config["fallback"]
        if outage["state"] in ("electing", "isolated"):
            actions = self._decide(now)
            own = outage["statements"].get(str(outage["n"]))
            if own and self.outage is outage and outage["state"] in ("electing", "isolated") \
                    and _seconds(now, outage["resent"]) >= RESEND:
                outage["resent"] = _ts(now)
                missing = [node for node in self._others() if node not in self.delivered.get(own, [])]
                actions += self._send([self.records[own]], missing)
            return actions
        if outage["state"] in ("following", "fallback", "rejecting") and outage["winner"]:
            actions = self._tally(outage["n"], outage["winner"], now)
            if actions: return actions
        if outage["state"] == "following":
            reference = outage["heard"] or outage["decided_at"]
            if reference and _seconds(now, reference) > settings["after"]:
                return self._reject("SILENT", outage["fallback"], outage["claim"], None, now)
        return []

    def receive(self, obj: dict, now: datetime, sender: str | None = None) -> list:
        identifier = network.object_id(obj)
        known = identifier in self.records
        self.records[identifier] = obj
        context, body = obj["t"], obj["body"]
        if context == network.STATS_CONTEXT and body["by"] not in self.config["roster"]: return []
        if context == network.STATS_CONTEXT: return self._statement(identifier, obj, now, sender, known)
        if self.outage is None or body["round"]["anchor"] != self.outage["anchor"]: return []
        if context == network.FALLBACK_CONTEXT:
            if body["round"]["n"] != self.outage["n"]: return []
            return self._consider(identifier, obj, now)
        if context == network.INCIDENT_CONTEXT and body["kind"] == "rejected" and not known:
            return self._relay(obj, sender) + self._tally(body["round"]["n"], body["subject"], now)
        return []

    def _statement(self, identifier: str, obj: dict, now: datetime, sender: str | None, known: bool) -> list:
        body = obj["body"]
        tick = body["last"]
        last = self.config["last"]
        if last is None or fallback.newer(tick["body"], last["body"]): self.config["last"] = tick
        actions = [] if known else self._relay(obj, sender)
        outage = self.outage
        if outage is None: return actions
        if body["round"]["anchor"] != outage["anchor"]:
            if fallback.newer(tick["body"], outage["last"]["body"]):
                if outage["state"] == "fallback": actions += self._step_down("SUPERSEDED", now)
                self.outage = None
                return actions + [("follow", None)] + self._open(tick, now)
            own = outage["statements"].get(str(outage["n"]))
            return actions + (self._send([self.records[own]], [body["by"]]) if own else [])
        if body["round"]["n"] > outage["n"]: return actions + self._adopt(body["round"]["n"], now)
        if body["round"]["n"] < outage["n"]:
            current = [obj for context in (network.STATS_CONTEXT, network.FALLBACK_CONTEXT) for _, obj in self._of(context)]
            return actions + self._send(current, [body["by"]])
        own = outage["statements"].get(str(outage["n"]))
        if own and body["by"] not in self.delivered.get(own, []):
            actions += self._send([self.records[own]], [body["by"]])
        if outage["state"] in ("electing", "isolated"): return actions + self._decide(now)
        return actions

    def _adopt(self, n: int, now: datetime) -> list:
        outage = self.outage
        rows = [obj["body"] for _, obj in self._statements(n).values()]
        decision, excluded = fallback.adopt(self.config["roster"], outage["excluded"], rows)
        if decision != "adopt": return []
        actions = self._step_down("SUPERSEDED", now) if outage["state"] == "fallback" else []
        outage["excluded"] = excluded
        actions += [("follow", None)] + self._enter(n, now)
        if self.own in excluded and self.outage is outage and outage["claim"] is None:
            for identifier, obj in self._of(network.FALLBACK_CONTEXT):
                actions += self._consider(identifier, obj, now)
        return actions

    def fallback_tick(self, tick: dict, now: datetime) -> tuple[list, bool]:
        body = tick["body"]
        outage = self.outage
        if outage is None:
            sealing = self.sealing
            if sealing is None or body["by"] not in sealing["fallbacks"] or body["by"] in sealing["refused"]:
                return [], False
            grace = max(STEP_DOWN_GRACE * body["interval"], (self.config.get("fallback") or {}).get("after") or 0)
            known = max(network.parse_ts(sealing["returned_at"]),
                        network.parse_ts(sealing.get("detected_at") or sealing["returned_at"]))
            if body["ts"] <= network.now_ts(known + timedelta(seconds=grace)): return [], False
            sealing["refused"].append(body["by"])
            incident = self._sign(network.INCIDENT_CONTEXT, {
                "kind": "rejected", "round": body["round"], "subject": body["by"], "claim": body["claim"],
                "reason": "STEP_DOWN_REFUSED", "evidence": tick, "detected_at": _ts(now)
            }, now)
            return [("record", incident)], False
        if body["round"]["anchor"] != outage["anchor"] or body["round"]["n"] != outage["n"]: return [], False
        if body["by"] == self.own: return [], outage["state"] == "fallback"
        actions = []
        if outage["claim"] is None and self.records.get(body["claim"], {}).get("t") == network.FALLBACK_CONTEXT:
            actions += self._consider(body["claim"], self.records[body["claim"]], now)
        pending = outage["pending"]
        if pending is not None and pending["claim"] == body["claim"] \
                and _seconds(now, pending["since"]) > self.config["fallback"]["collect"]:
            return actions + self._reject("NOT_ELECTED", body["by"], body["claim"], None, now), False
        if outage["state"] != "following" or body["by"] != outage["fallback"] or outage["claim"] is None:
            return actions, False
        claim = self.records[outage["claim"]]["body"]
        problem = fallback.deviation(body, claim, outage["claim"])
        if problem: return actions + self._reject(problem, body["by"], outage["claim"], tick, now), False
        outage["heard"] = _ts(now)
        return actions, True

    def signed_by_fallback(self, obj: dict, now: datetime) -> list:
        outage = self.outage
        if outage is None or outage["fallback"] in (None, self.own) or obj.get("t") not in network.PRIMARY_CONTEXTS:
            return []
        if obj.get("key") is None or network.fingerprint(obj["key"]) != outage["fallback"]: return []
        if not network.signed_by(obj): return []
        return self._reject("PRIMARY_ONLY_SIGNED", outage["fallback"], outage["claim"], obj, now)

    def delivered_to(self, identifier: str, node: str):
        if identifier in self.delivered and node not in self.delivered[identifier]: self.delivered[identifier].append(node)

    def round_objects(self) -> list:
        if self.outage is None: return []
        return [obj for identifier, obj in sorted(self.records.items())
                if obj["t"] in network.RECORD_CONTEXTS and obj["body"]["round"]["anchor"] == self.outage["anchor"]]

    def summary(self) -> dict:
        outage = self.outage
        if outage is None: return { "state": "normal" }
        return { "state": outage["state"], "anchor": outage["anchor"],
                 "last_tick": { key: outage["last"]["body"][key] for key in ("seq", "boot", "ts") },
                 "detected_at": outage["detected_at"], "round": outage["n"], "fallback": outage["fallback"],
                 "claim": outage["claim"], "since": outage["since"], "excluded": list(outage["excluded"]),
                 "statements": len(self._statements()), "roster": len(self._roster()) }

    def export(self) -> dict:
        return { "config": self.config, "outage": self.outage, "sealing": self.sealing, "history": self.history,
                 "delivered": self.delivered,
                 "records": [obj for obj in self.records.values()
                             if self.outage is not None and obj["body"]["round"]["anchor"] == self.outage["anchor"]
                             or self.sealing is not None and obj["body"]["round"]["anchor"] == self.sealing["anchor"]] }

    def restore(self, data: dict | None):
        if not isinstance(data, dict): return
        self.config.update(data.get("config") or {})
        self.outage, self.sealing = data.get("outage"), data.get("sealing")
        self.history, self.delivered = list(data.get("history") or []), dict(data.get("delivered") or {})
        self.records = { network.object_id(obj): obj for obj in data.get("records") or [] }
