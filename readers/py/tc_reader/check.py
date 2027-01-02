"""The taskchain offline checker (SPEC 6, A1-A5) and canonical report."""

import copy

from .errors import FormatError
from .record import (
    digest, body_digest, terms_digest, offer_terms_digest,
)
from . import canon

ITEM_TYPES = {"origin", "offer", "acceptance", "refusal",
              "release-request", "release", "completion", "report", "closure"}
STANDING_TYPES = {"binding", "grant", "withdrawal", "assertion", "roster"}
ZERO32 = b"\x00" * 32

PASS = "pass"
FAIL = "fail"
UNKNOWN = "unknown"


class CheckResult:
    __slots__ = ("value", "reason", "missing", "outside", "kind")

    def __init__(self, value, reason="", missing=None, outside=False, kind=None):
        self.value = value
        self.reason = reason
        self.missing = set(missing or ())
        self.outside = outside
        if kind is None:
            kind = "verdict" if value in (PASS, FAIL) else "unavailable"
        self.kind = kind

    def clone(self):
        return CheckResult(self.value, self.reason, self.missing, self.outside,
                           self.kind)

    def hex_missing(self):
        return sorted(x.hex() if isinstance(x, bytes) else x
                      for x in self.missing)


def _ok():
    return CheckResult(PASS, "", [], False)


def _fail(reason, missing=None, outside=False):
    return CheckResult(FAIL, reason, missing, outside)


def _unknown(reason, missing=None, outside=False):
    return CheckResult(UNKNOWN, reason, missing, outside)


def _node_dict(node):
    return node.values if node is not None else None


def _terms(node):
    """Return a dict view of a terms Node."""
    if node is None:
        return None
    v = node.values
    stages = []
    for st in v[4]:
        sv = st.values
        conds = []
        for c in sv[2]:
            cv = c.values
            conds.append({"name": cv[1], "need": cv[2], "value": cv[3]})
        stages.append({"role": sv[1], "conditions": conds, "floor": sv[3]})
    ow = v[5]
    owner = {"kind": ow.values[1], "key": ow.values[2]}
    points = None
    if v[9] is not None:
        points = [{"name": p.values[1], "return": p.values[2]}
                  for p in v[9]]
    pols = [{"id": p.values[1], "version": p.values[2],
             "digest": p.values[3]} for p in v[12]]
    env = None
    if v[13] is not None:
        ev = v[13].values
        decl = ev[1].values if ev[1] is not None else None
        lim = ev[2].values if ev[2] is not None else None
        env = {"declarations": decl, "limits": lim}
    dang = v[11]
    dangerous = {"categories": list(dang.values[1]),
                 "decider": dang.values[2]}
    return {
        "raw": node,
        "identifier": v[1],
        "salt": v[2],
        "outcome": v[3],
        "stages": stages,
        "owner": owner,
        "same_authority": v[6],
        "change_permission": v[7],
        "grade": v[8],
        "points": points,
        "reassignment": v[10],
        "dangerous": dangerous,
        "policies": pols,
        "envelope": env,
        "refusal_allowance": v[14],
        "overlap": v[15],
        "dispute": v[16],
    }


def _offer_terms(node):
    if node is None:
        return None
    v = node.values
    points = None
    if v[5] is not None:
        points = [{"name": p.values[1], "return": p.values[2]}
                  for p in v[5]]
    decl = v[6].values if v[6] is not None else None
    lim = v[7].values if v[7] is not None else None
    exposed = [{"data": e.values[1], "level": e.values[2]}
               for e in v[8]]
    return {
        "raw": node,
        "salt": v[1], "task": v[2], "outcome": v[3], "role": v[4],
        "points": points, "declarations": decl, "limits": lim,
        "exposed": exposed, "end": v[9], "dispute": v[10],
        "retention": v[11], "overlap": v[12],
    }


def _limit_effort(limits):
    if limits is None:
        return None
    e = limits[1]
    if e is None:
        return None
    return {"amount": e.values[1], "unit": e.values[2],
            "checking": e.values[3]}


def _limit_time(limits):
    if limits is None:
        return None
    t = limits[2]
    if t is None:
        return None
    return {"kind": t.values[1], "clock": t.values[2], "value": t.values[3]}


def _limit_disclosure(limits):
    if limits is None:
        return []
    out = []
    for d in limits[3]:
        dv = d.values
        out.append({"material": dv[1], "level": dv[2],
                    "keys": list(dv[3])})
    return out


def _limit_loss(limits):
    if limits is None:
        return None
    return limits[4]


class ItemNode:
    __slots__ = ("rec", "digest", "type", "h", "b", "item",
                 "history", "citations", "direct_missing")

    def __init__(self, rec, item, history, citations, direct_missing):
        self.rec = rec
        self.digest = rec.digest
        self.type = rec.type_name
        self.h = rec.header.values
        self.b = rec.body.values if rec.body is not None else None
        self.item = item
        self.history = history
        self.citations = citations
        self.direct_missing = direct_missing

    @property
    def header(self):
        return self.rec.header

    @property
    def body(self):
        return self.rec.body

    @property
    def body_raw(self):
        return self.rec.body_raw

    @property
    def type_name(self):
        return self.rec.type_name


class Checker:
    def __init__(self, bundle, trust, reports, exchanged=False,
                 relied=None, max_level=3, item_filter=None, diagnose=False):
        self.bundle = bundle
        self.trust = trust
        self.reports = [r for r in reports if r is not None]
        self.report_slots = reports
        self.exchanged = exchanged
        self.relied = set((relied or []))
        self.max_level = max_level
        self.item_filter = item_filter
        self.diagnose = diagnose
        self.universe = {}
        self.universe.update(trust.records)
        self.universe.update(bundle.records)
        self._history_cache = {}
        self._cit_cache = {}

    # ---- history -----------------------------------------------------
    def citations(self, rec):
        if rec.digest in self._cit_cache:
            return self._cit_cache[rec.digest]
        h = rec.header.values
        b = rec.body.values if rec.body is not None else None
        t = rec.type_name
        out = []
        for d in h[7]:
            if d != ZERO32:
                out.append(d)
        if t == "offer":
            if h[17] != ZERO32:
                out.append(h[17])
            if b is not None:
                out.extend(x for x in b[5] if x != ZERO32)
        elif t == "acceptance":
            if h[16] != ZERO32:
                out.append(h[16])
            if b is not None:
                perm = b[4]
                if perm is not None:
                    out.extend(x for x in perm.values[2] if x != ZERO32)
        elif t in ("refusal", "release-request"):
            if h[16] != ZERO32:
                out.append(h[16])
        elif t == "release":
            if h[16] != ZERO32:
                out.append(h[16])
            if h[17] is not None and h[17] != ZERO32:
                out.append(h[17])
        elif t == "completion":
            if h[16] != ZERO32:
                out.append(h[16])
        elif t == "report":
            if h[17] != ZERO32:
                out.append(h[17])
        elif t == "closure":
            if h[17] != ZERO32:
                out.append(h[17])
        elif t == "grant":
            if h[18] != ZERO32:
                out.append(h[18])
        elif t == "withdrawal":
            if h[16] != ZERO32:
                out.append(h[16])
        elif t == "roster":
            if b is not None and b[5] != ZERO32:
                out.append(b[5])
        # de-duplicate preserving order
        seen = []
        for d in out:
            if d not in seen:
                seen.append(d)
        self._cit_cache[rec.digest] = seen
        return seen

    def history(self, rec):
        if rec.digest in self._history_cache:
            return self._history_cache[rec.digest]
        seen = set()
        stack = [rec]
        while stack:
            r = stack.pop()
            if r.digest in seen:
                continue
            seen.add(r.digest)
            for d in self.citations(r):
                if d in seen:
                    continue
                a = self.universe.get(d)
                if a is not None:
                    stack.append(a)
        self._history_cache[rec.digest] = seen
        return seen

    def roster_refs(self, rec):
        """Header 8 kind-1 roster references of all held records in history."""
        refs = []
        for d in self.history(rec):
            r = self.universe.get(d)
            if r is None:
                continue
            h = r.header.values
            rs = h[8]
            if rs.values[1] == 1:
                refs.append({
                    "issuer": rs.values[2], "id": rs.values[3],
                    "version": rs.values[4], "digest": rs.values[5],
                    "entry": rs.values[6],
                })
        return refs

    def cross_item(self, rec):
        item = rec.header.values[3]
        for d in self.citations(rec):
            r = self.universe.get(d)
            if r is None:
                continue
            ri = r.header.values[3]
            if ri != "-" and item != "-" and ri != item:
                return True
        return False

    def direct_missing(self, rec):
        out = []
        for d in self.citations(rec):
            if d not in self.universe:
                out.append(d)
        return out

    # ---- entries / roster evidence ----------------------------------
    def _hdr8_key(self, rec):
        rs = rec.header.values[8]
        v = rs.values
        if v[1] != 1:
            return None
        return (v[2], v[3], v[4], v[5], v[6])

    def _entry_is_authenticated(self, entry, ctx):
        """Stage A authentication of a type 20 entry (without citer match)."""
        v = entry.header.values[8].values
        signer = entry.header.values[5]
        if signer not in self.trust.issuer_keys:
            return CheckResult(UNKNOWN, "roster/issuer-unpinned",
                               [signer.hex()])
        if v[2] != signer:
            return _fail("roster/subject-differs", [])
        # header 6 binding, if held, must be a valid binding by same key.
        bd = entry.header.values[6]
        if bd != ZERO32 and bd in self.universe:
            binding = self.universe[bd]
            if binding.type_name != "binding" or \
                    binding.header.values[5] != signer or \
                    not self._binding_struct_valid(binding):
                return _fail("roster/issuer-binding", [bd])
        # unique names
        if entry.body is None:
            return CheckResult(UNKNOWN, "roster/entry-missing", [entry.digest])
        roles = entry.body.values[4]
        seen_roles = set()
        for role in roles:
            rv = role.values
            if rv[1] in seen_roles:
                return _fail("roster/duplicate-name", [])
            seen_roles.add(rv[1])
            seen_conds = set()
            for c in rv[3]:
                cv = c.values
                if cv[1] in seen_conds:
                    return _fail("roster/duplicate-name", [])
                seen_conds.add(cv[1])
        return _ok()

    def _entry_in_history(self, entry, citer):
        key = self._hdr8_key(entry)
        if key is None:
            return False
        for ref in self.roster_refs(citer):
            if (ref["issuer"], ref["id"], ref["version"],
                    ref["digest"], ref["entry"]) == key:
                return True
        return False

    def _placement_eval(self, citer, clock, point):
        """Return ('after'|'before'|'both'|None) relative to point."""
        after = False
        before = False
        hist = self.history(citer)
        for pl in self.trust.placements:
            if pl["clock"] != clock or pl["point"] != point:
                continue
            if pl["side"] == "after" and pl["record"] in hist:
                after = True
            if pl["side"] == "before" and pl["record"] == citer.digest:
                before = True
        if after and before:
            return "both"
        if after:
            return "after"
        if before:
            return "before"
        return None

    def _used_fields_differ(self, e1, e2):
        b1 = e1.body.values if e1.body is not None else None
        b2 = e2.body.values if e2.body is not None else None
        if b1 is None or b2 is None:
            return True
        if b1[2] != b2[2]:
            return True
        if b1[3] != b2[3]:
            return True
        def roles_sig(r):
            out = []
            for role in r:
                rv = role.values
                conds = [(c.values[1], c.values[2], c.values[3])
                         for c in rv[3]]
                out.append((rv[1], rv[2], tuple(conds)))
            return tuple(out)
        if roles_sig(b1[4]) != roles_sig(b2[4]):
            return True
        if b1[5] != b2[5]:
            return True
        if b1[6] is not None or b2[6] is not None:
            fr1 = None if b1[6] is None else (b1[6].values[1], b1[6].values[2])
            fr2 = None if b2[6] is None else (b2[6].values[1], b2[6].values[2])
            if fr1 != fr2:
                return True
        return False

    def verify_entry(self, entry, citer, marker_key):
        """A3 stages A, B, C for entry in citer's context.

        Returns CheckResult with .outside when a failure stems from records
        outside the citer's history.
        """
        st = self._entry_is_authenticated(entry, self)
        if st.value != PASS:
            return st
        # subject must be the citer's/marker key
        if entry.header.values[16] != marker_key:
            return _fail("roster/subject-differs", [])
        # citer header 8 tuple must equal entry header 8.2..8.6
        ek = self._hdr8_key(entry)
        ck = self._hdr8_key(citer)
        if ck is None or ek != ck:
            return _fail("roster/subject-differs", [])

        # Stage B step 1 (in force) is normally handled as citer validity;
        # still check superseding later versions below.
        # Stage B step 2 freshness
        b = entry.body.values
        fresh = b[6]
        if fresh is not None:
            clock = fresh.values[1]
            until = fresh.values[2]
            order = self._placement_eval(citer, clock, until)
            if order == "both":
                return _unknown("roster/placement-conflict", [])
            if order == "after":
                return _fail("roster/stale", [])
            if order is None:
                return _unknown("roster/freshness-unplaced", [])

        # Stage B step 3 superseding
        ver = entry.header.values[8].values[4]
        issuer = entry.header.values[8].values[2]
        rid = entry.header.values[8].values[3]
        refs = self.roster_refs(citer)
        ref_versions = {r["version"] for r in refs
                        if r["issuer"] == issuer and r["id"] == rid}
        entry_subject = entry.header.values[16]
        entry_name = entry.header.values[8].values[6]
        for cand in self.trust.roster_records:
            if cand.type_name != "roster":
                continue
            ch = cand.header.values
            cr = ch[8].values
            if cr[2] != issuer or cr[3] != rid:
                continue
            if cr[4] <= ver:
                continue
            if cr[4] in ref_versions:
                continue
            # authenticated later version
            ast = self._entry_is_authenticated(cand, self)
            if ast.value != PASS:
                continue
            same_subject = ch[16] == entry_subject
            same_name = cr[6] == entry_name
            if not (same_subject or same_name):
                continue
            if not self._used_fields_differ(entry, cand):
                continue
            eff = cand.body.values[7] if cand.body is not None else None
            if eff is None:
                return _unknown("roster/superseded-unordered",
                                [cand.digest])
            order = self._placement_eval(citer, eff.values[1],
                                         eff.values[2])
            if order == "both":
                return _unknown("roster/placement-conflict", [])
            if order == "after":
                return _fail("roster/superseded", [cand.digest],
                             outside=not self._entry_in_history(cand, citer))
            if order is None:
                return _unknown("roster/superseded-unordered",
                                [cand.digest])

        # Stage C contradiction: authenticated entries of one (issuer,id,ver)
        group = []
        for cand in self.trust.roster_records:
            if cand.type_name != "roster":
                continue
            ch = cand.header.values
            cr = ch[8].values
            if cr[2] != issuer or cr[3] != rid or cr[4] != ver:
                continue
            ast = self._entry_is_authenticated(cand, self)
            if ast.value == PASS:
                group.append((cand, ast))
        # find equivocation involving our entry
        bad = {}
        for i in range(len(group)):
            c1 = group[i][0]
            for j in range(i + 1, len(group)):
                c2 = group[j][0]
                if c1.digest == c2.digest:
                    continue
                h1 = c1.header.values
                h2 = c2.header.values
                r1 = h1[8].values
                r2 = h2[8].values
                shared = (r1[6] == r2[6]) or (h1[16] == h2[16])
                diff_digest = h1[8].values[5] != h2[8].values[5]
                if shared or diff_digest:
                    if entry.digest in (c1.digest, c2.digest):
                        bad[c1.digest] = c1
                        bad[c2.digest] = c2
        if bad:
            digs = sorted(bad.keys())
            both_in = all(self._entry_in_history(bad[d], citer)
                          for d in digs)
            return _fail("roster/contradicted", digs,
                         outside=not both_in)
        return _ok()

    # ---- grade evidence (A5) ----------------------------------------
    def _assertion_verified(self, assertion, marker_key, citer):
        h = assertion.header.values
        signer = h[5]
        if signer not in self.trust.issuer_keys:
            return False, "roster/issuer-unpinned"
        if h[16] != marker_key:
            return False, "roster/subject-differs"
        b = assertion.body.values if assertion.body is not None else None
        if b is not None and b[2] is not None:
            clock = b[2].values[1]
            until = b[2].values[2]
            order = self._placement_eval(citer, clock, until)
            if order in ("after", "both") or order is None:
                return False, "roster/stale"
        # Stage C: differing assertions on one subject
        for other in self.trust.assertions:
            if other.digest == assertion.digest:
                continue
            if other.header.values[16] != marker_key:
                continue
            ost, _ = self._assertion_verified_no_c(other, marker_key)
            if ost:
                return False, "roster/contradicted"
        return True, ""

    def _assertion_verified_no_c(self, assertion, marker_key):
        h = assertion.header.values
        if h[5] not in self.trust.issuer_keys:
            return False, "roster/issuer-unpinned"
        if h[16] != marker_key:
            return False, "roster/subject-differs"
        return True, ""

    def _binding_struct_valid(self, binding):
        if binding.type_name != "binding":
            return False
        if binding.body is None:
            return False
        h = binding.header.values
        if h[3] != "-" or h[4] != ZERO32 or h[6] != ZERO32:
            return False
        facts = binding.body.values[2]
        if len(facts) != 6:
            return False
        return True

    def find_binding(self, digest_or_none, key=None, rec=None):
        """Find binding by digest (header6) or by key."""
        if digest_or_none is not None and digest_or_none != ZERO32:
            br = self.universe.get(digest_or_none)
            if br is not None and br.type_name == "binding":
                if key is None or br.header.values[5] == key:
                    if self._binding_struct_valid(br):
                        return br
            return None
        if key is not None:
            for r in list(self.universe.values()):
                if r.type_name == "binding" and r.header.values[5] == key:
                    if self._binding_struct_valid(r):
                        return r
        return None

    def _binding_verified_for_record(self, rec, key):
        bd = rec.header.values[6]
        b = self.find_binding(bd, key, rec)
        if b is None:
            return False, "missing"
        # roster regression validity on binding
        bad = self._roster_regression(b)
        if bad:
            return False, "invalid"
        return True, ""

    def _grade_evidence(self, key, rec, need):
        """Return CheckResult pass/fail/unknown for grade need (0..4)."""
        entries_held = []
        verified_grades = []
        any_unknown_held = False
        # (a) entry named by the record, passing A3
        ck = self._hdr8_key(rec)
        if ck is not None:
            for cand in self.trust.roster_records:
                if cand.type_name != "roster":
                    continue
                if self._hdr8_key(cand) != ck:
                    continue
                entries_held.append(cand)
                if cand.header.values[16] != key:
                    continue
                st = self.verify_entry(cand, rec, key)
                if st.value == PASS:
                    g = cand.body.values[2] if cand.body is not None else None
                    if g is not None:
                        # anchored G2 can meet a D L2 need; simple handling
                        verified_grades.append(g)
                elif st.value == UNKNOWN:
                    any_unknown_held = True
                # fail ignored if another evidence verifies
        # (b) assertions for key, verified
        assertions_held = []
        for a in self.trust.assertions:
            if a.header.values[16] != key:
                continue
            assertions_held.append(a)
            ok, _ = self._assertion_verified(a, key, rec)
            if ok:
                verified_grades.append(3)
            else:
                any_unknown_held = True
        if verified_grades:
            if min(verified_grades) < need:
                return _fail("M-8/floor-not-met", [])
            return _ok()
        # no verified entry/assertion
        if need <= 1:
            ok, why = self._binding_verified_for_record(rec, key)
            if ok and not entries_held and not assertions_held:
                return CheckResult(PASS, "", [], False)
        return _unknown("M-8/grade-evidence-missing", [])

    def _floor_for_level(self, level, anchored_ok=False):
        if level <= 1:
            return 1
        return 3

    # ---- checking helpers -------------------------------------------
    def _terms_for_item(self, item_nodes):
        origin = None
        for n in item_nodes.values():
            if n.type == "origin":
                origin = n
                break
        if origin is None or origin.b is None:
            return origin, None, None
        terms_raw = origin.rec.body.meta[2].raw_value
        return origin, _terms(origin.b[2]), terms_digest(bytes(terms_raw))

    def _offer_from(self, acc, nodes):
        d = acc.h[16]
        return nodes.get(d)

    def _entry_named(self, rec, key=None):
        ck = self._hdr8_key(rec)
        if ck is None:
            return None
        for cand in self.trust.roster_records:
            if cand.type_name == "roster" and self._hdr8_key(cand) == ck:
                if key is None or cand.header.values[16] == key:
                    return cand
        return None

    def _roster_regression(self, rec):
        rs = rec.header.values[8].values
        if rs[1] != 1:
            return None
        issuer, rid, ver, dig = rs[2], rs[3], rs[4], rs[5]
        for ref in self.roster_refs(rec):
            if ref["issuer"] != issuer or ref["id"] != rid:
                continue
            if ref["version"] > ver:
                return "roster-regressed"
        seen = {}
        for ref in self.roster_refs(rec):
            if ref["issuer"] != issuer or ref["id"] != rid:
                continue
            seen.setdefault(ref["version"], set()).add(ref["digest"])
        for v, ds in seen.items():
            if len(ds) > 1:
                return "roster-digest-differs"
            if v == ver and next(iter(ds)) != dig:
                return "roster-digest-differs"
        return None

    def _not_after_closure(self, rec, validity):
        for d in self.history(rec):
            if d == rec.digest:
                continue
            r = self.universe.get(d)
            if r is None:
                continue
            if r.type_name == "closure" and validity.get(d) == "valid":
                return True
        return False

    # ---- M-1 ---------------------------------------------------------
    def check_M1(self, a, nodes, origin, terms, phase):
        o = self._offer_from(a, nodes)
        if o is None:
            return CheckResult(UNKNOWN, "M-1/offer-missing", [a.h[16]])
        if origin is None:
            return _unknown("M-1/origin-missing", [])
        # multiple origins
        if sum(1 for n in nodes.values() if n.type == "origin") > 1:
            return _fail("M-1/multiple-origins", [])
        if a.h[3] != o.h[3] or a.h[3] != origin.h[3]:
            return _fail("M-1/header-mismatch", [])
        if a.h[4] != o.h[4] or a.h[4] != origin.h[4]:
            return _fail("M-1/terms-differ", [])
        roster_kind = a.h[8].values[1]
        if roster_kind != 0:
            return _ok()
        # without roster compare offer-terms digests; needs both bodies
        if not a.rec.body_raw:
            return _unknown("M-1/body-missing", [a.h[11]])
        if not o.rec.body_raw:
            return _unknown("M-1/offer-body-missing", [o.h[11]])
        ot_node = o.b[4]
        if ot_node is None:
            return _fail("M-1/offer-terms-missing", [])
        ot_raw = o.rec.body.meta[4].raw_value
        want = offer_terms_digest(bytes(ot_raw))
        got = a.b[6]
        if got is None:
            return _fail("M-1/offer-terms-missing", [])
        if got != want:
            return _fail("M-1/offer-terms-differ", [])
        return _ok()

    # ---- M-3 ---------------------------------------------------------
    def check_M3(self, a, nodes, validity):
        o = self._offer_from(a, nodes)
        if o is None:
            return CheckResult(UNKNOWN, "M-3/offer-missing", [a.h[16]])
        st = validity.get(o.digest)
        if st == "invalid":
            return _fail("M-3/offer-invalid", [])
        if a.h[5] != o.h[19]:
            return _fail("M-3/not-receiver", [])
        return _ok()

    # ---- M-2 ---------------------------------------------------------
    def check_M2(self, a, nodes, origin, validity, verdicts):
        o = self._offer_from(a, nodes)
        if o is None:
            return CheckResult(UNKNOWN, "M-2/offer-missing", [a.h[16]])
        ost = validity.get(o.digest)
        if ost == "invalid":
            return _fail("M-2/offer-invalid", [])
        if ost == "undetermined":
            return CheckResult(UNKNOWN, "M-2/offer-undetermined", [])
        bd = o.h[17]
        basis = nodes.get(bd)
        if basis is None:
            # could be held in trust? basis is origin or acceptance -> bundle
            return CheckResult(UNKNOWN, "M-2/basis-missing", [bd])
        if bd not in a.history:
            return CheckResult(UNKNOWN, "M-2/history-missing", [bd])
        bst = validity.get(bd)
        if bst == "invalid":
            return _fail("M-2/basis-invalid", [])
        if bst == "undetermined":
            return CheckResult(UNKNOWN, "M-2/basis-undetermined", [bd])
        if basis.type == "origin":
            if basis.h[3] != a.h[3]:
                return _fail("M-2/basis-invalid", [])
            base_sign = basis.h[5]
        elif basis.type == "acceptance":
            bv = verdicts.get(bd)
            if bv is None:
                return CheckResult(UNKNOWN, "M-2/basis-undetermined", [bd])
            if bv == "pending":
                return CheckResult(UNKNOWN, "M-2/basis-pending", [])
            if bv == "rejected":
                return _fail("M-2/basis-invalid", [])
            # accepted or mismatch branch counts
            base_sign = basis.h[5]
        else:
            return _fail("M-2/basis-invalid", [])
        if base_sign != o.h[5]:
            return _fail("M-2/basis-not-assignee", [])
        # nothing in acceptor's history moved the work away before the offer
        o_hist = self.history(o.rec)
        for d in a.history:
            n = nodes.get(d)
            if n is None or n.type != "acceptance" or d == a.digest:
                continue
            if verdicts.get(d) == "accepted":
                if d not in o_hist and n.h[5] != o.h[5]:
                    return _fail("M-2/basis-not-assignee", [])
        return _ok()

    # ---- M-4 ---------------------------------------------------------
    def _entry_supports_condition(self, entry, role_name, cond_name, cond_val,
                                  need):
        if entry.body is None:
            return "unknown"
        for role in entry.body.values[4]:
            rv = role.values
            if rv[1] != role_name:
                continue
            for c in rv[3]:
                cv = c.values
                if cv[1] != cond_name:
                    continue
                if cv[3] != cond_val:
                    return "fail"
                if need == 2 and cv[2] != 2:
                    return "fail"
                if need == 1 and cv[2] < 1:
                    return "fail"
                return "pass"
        return "fail"

    def check_M4(self, a, nodes, origin, terms, validity):
        o = self._offer_from(a, nodes)
        if not a.rec.body_raw:
            return CheckResult(UNKNOWN, "M-4/body-missing", [a.h[11]])
        if o is None:
            return CheckResult(UNKNOWN, "M-4/offer-missing", [a.h[16]])
        if not o.rec.body_raw:
            return CheckResult(UNKNOWN, "M-4/offer-body-missing", [o.h[11]])
        if terms is None:
            return CheckResult(UNKNOWN, "M-4/terms-missing", [])
        stage_i = o.b[2]
        if stage_i >= len(terms["stages"]):
            return _fail("M-4/stage-range", [])
        stage = terms["stages"][stage_i]
        role = a.b[2]
        if role != o.b[3] or role != stage["role"]:
            return _fail("M-4/role-mismatch", [])
        # conditions
        acc_conds = []
        for c in a.b[3]:
            cv = c.values
            acc_conds.append({"name": cv[1], "value": cv[2], "mark": cv[3],
                              "evidence": cv[4]})
        names = [c["name"] for c in acc_conds]
        if len(names) != len(set(names)):
            return _fail("M-4/condition-duplicate", [])
        roster_kind = a.h[8].values[1]
        first_fail = None
        first_unknown = None
        for sc in stage["conditions"]:
            matching = [c for c in acc_conds if c["name"] == sc["name"]]
            if not matching:
                if first_fail is None:
                    first_fail = _fail("M-4/condition-missing", [])
                continue
            if len(matching) > 1:
                if first_fail is None:
                    first_fail = _fail("M-4/condition-duplicate", [])
                continue
            c = matching[0]
            if c["value"] != sc["value"]:
                if first_fail is None:
                    first_fail = _fail("M-4/condition-value", [])
                continue
            need = sc["need"]
            if roster_kind == 0 and need == 2:
                if first_fail is None:
                    first_fail = _fail("M-4/verified-need-unsupported", [])
                continue
            mark = c["mark"]
            if mark == 2:  # declared
                if need == 1:
                    continue
                if first_fail is None:
                    first_fail = _fail("M-4/condition-mark", [])
                continue
            if mark == 3:  # unknown
                if first_fail is None:
                    first_fail = _fail("M-4/condition-mark", [])
                continue
            # supported (mark == 1)
            evd = c["evidence"]
            if evd is None:
                if need == 2:
                    if first_fail is None:
                        first_fail = _fail("M-4/evidence-missing", [])
                continue
            ev = self.universe.get(evd)
            if ev is None:
                if need == 1:
                    continue
                if first_unknown is None:
                    first_unknown = CheckResult(
                        UNKNOWN, "M-4/evidence-missing", [evd])
                continue
            if ev.type_name == "roster":
                st = self.verify_entry(ev, a.rec, a.h[5])
                if st.value == FAIL and not st.outside:
                    if first_fail is None:
                        first_fail = _fail("M-4/evidence-invalid", [])
                    continue
                if st.value == UNKNOWN or (st.value == FAIL and st.outside):
                    if need == 1:
                        continue
                    if first_unknown is None:
                        first_unknown = CheckResult(
                            UNKNOWN, "M-4/evidence-missing", [evd])
                    continue
                sup = self._entry_supports_condition(
                    ev, role, sc["name"], sc["value"], need)
                if sup == "fail":
                    if first_fail is None:
                        first_fail = _fail("M-4/evidence-invalid", [])
                elif sup == "unknown":
                    if need == 2:
                        if first_unknown is None:
                            first_unknown = CheckResult(
                                UNKNOWN, "M-4/evidence-missing", [evd])
                continue
            elif ev.type_name == "assertion":
                # assertions do not support stage conditions in v1
                if need == 2:
                    if first_unknown is None:
                        first_unknown = CheckResult(
                            UNKNOWN, "M-4/evidence-missing", [evd])
                continue
            else:
                if need == 2:
                    if first_unknown is None:
                        first_unknown = CheckResult(
                            UNKNOWN, "M-4/evidence-missing", [evd])
                continue
        if first_fail is not None:
            return first_fail
        if first_unknown is not None:
            return first_unknown
        # claim record below G3: same predicate as the origin floor
        # (envelope absent, or dangerous category with a person decider;
        # terms 8 grade text is a plain field and is never compared)
        below_g3 = terms["envelope"] is None or (
            terms["dangerous"]["categories"] and
            terms["dangerous"]["decider"] is not None)
        if below_g3:
            claim = a.b[5]
            if claim is None:
                return _fail("M-4/claim-missing", [])
            cv = claim.values
            if cv[1] != role:
                return _fail("M-4/claim-mismatch", [])
            def cond_sig(lst):
                return sorted((c.values[1], c.values[2], c.values[3])
                              for c in lst)
            if cond_sig(cv[2]) != cond_sig(a.b[3]):
                return _fail("M-4/claim-mismatch", [])
        return _ok()

    # ---- M-5 no-roster ----------------------------------------------
    def _offer_terms_compliant(self, ot, terms, offer, stage):
        # declarations E-1..E-5 all 1
        decl = ot["declarations"]
        if decl is not None:
            for i in range(1, 6):
                if decl.get(i) != 1:
                    return _fail("M-5/declarations-not-compliant", [])
        else:
            return _fail("M-5/declarations", [])
        # exposed L0/L1
        for e in ot["exposed"]:
            if e["level"] > 1:
                return _fail("M-5/exposed-level", [])
        lim = ot["limits"]
        eff = _limit_effort(lim)
        if eff is None or eff["amount"] <= 0 or eff["checking"] != 1:
            return _fail("M-5/effort", [])
        tm = _limit_time(lim)
        if tm is None:
            return _fail("M-5/time", [])
        if tm["kind"] == 1:
            pass
        elif tm["kind"] == 2:
            if tm["clock"] is None:
                return _fail("M-5/time-clock", [])
        else:
            return _fail("M-5/time", [])
        if tm["value"] is None:
            return _fail("M-5/time", [])
        issuer = offer.h[5]
        receiver = offer.h[19]
        discs = _limit_disclosure(lim)
        for d in discs:
            if d["material"] == ZERO32:
                return _fail("M-5/disclosure-material", [])
            if d["level"] > 1:
                return _fail("M-5/disclosure-level", [])
            if set(d["keys"]) != {issuer, receiver} or \
                    len(d["keys"]) != 2:
                return _fail("M-5/disclosure-keys", [])
        loss = _limit_loss(lim)
        if loss is None or len(loss) == 0:
            return _fail("M-5/loss", [])
        if ot["overlap"] is not None:
            return _fail("M-5/overlap", [])
        # agreeing with item terms
        if terms["envelope"] is None:
            return _fail("M-5/envelope-absent", [])
        env = terms["envelope"]
        if ot["role"] != stage["role"]:
            return _fail("M-5/stage-role", [])
        tp = terms["points"]
        op = ot["points"]
        if tp is None:
            if op is not None:
                return _fail("M-5/points", [])
        else:
            tsig = [(p["name"], p["return"]) for p in tp]
            osig = [] if op is None else [(p["name"], p["return"]) for p in op]
            if tsig != osig:
                return _fail("M-5/points", [])
        if ot["dispute"] != terms["dispute"]:
            return _fail("M-5/dispute", [])
        if env["declarations"] is not None:
            for i in range(1, 6):
                if ot["declarations"].get(i) != env["declarations"].get(i):
                    return _fail("M-5/declarations", [])
        env_lim = env["limits"]
        if env_lim is None:
            return _fail("M-5/envelope-absent", [])
        if _limit_loss(lim) != _limit_loss(env_lim):
            return _fail("M-5/loss", [])
        e_eff = _limit_effort(env_lim)
        if e_eff is None:
            return _fail("M-5/effort", [])
        if eff["unit"] != e_eff["unit"] or eff["checking"] != e_eff["checking"] \
                or eff["amount"] > e_eff["amount"]:
            return _fail("M-5/effort", [])
        e_tm = _limit_time(env_lim)
        if e_tm is None:
            return _fail("M-5/time", [])
        if tm["kind"] != e_tm["kind"] or tm["clock"] != e_tm["clock"] or \
                tm["value"] != e_tm["value"]:
            return _fail("M-5/time", [])
        env_discs = _limit_disclosure(env_lim)
        for d in discs:
            match = [x for x in env_discs if x["material"] == d["material"]]
            if not match:
                return _fail("M-5/disclosure-material", [])
            if not any(x["level"] >= d["level"] for x in match):
                return _fail("M-5/disclosure-level", [])
        return _ok()

    def node_of(self, rec):
        if isinstance(rec, ItemNode):
            return rec
        return ItemNode(rec, rec.header.values[3], self.history(rec),
                        self.citations(rec), self.direct_missing(rec))

    def _grant_target_matches(self, g, item, terms_dig, stage_i, role,
                              acceptor):
        g = self.node_of(g)
        target = g.b[3] if g.rec.body is not None else None
        if target is None:
            return "missing"
        tv = target.values
        if tv[1] != item:
            return "wrong"
        if tv[2] != terms_dig:
            return "wrong"
        if tv[3] != stage_i:
            return "wrong"
        if tv[4] != 1:  # accept role
            return "wrong"
        if tv[5] != acceptor:
            return "wrong"
        return "ok"

    def _grant_scope_matches(self, g, item, terms_dig, stage_i, role,
                             acceptor, exposed, offer):
        g = self.node_of(g)
        if g.rec.body is None:
            return "fail", "M-5/wrong-scope"
        scope = g.b[2]
        sv = scope.values
        if sv[1] != item or sv[2] != terms_dig:
            return "fail", "M-5/wrong-scope"
        if g.h[16] != acceptor:
            return "fail", "M-5/no-positive-grant"
        acts = [a.values for a in sv[3]]
        has_accept_role = any(a[1] == 1 and a[2] == role for a in acts)
        if not has_accept_role:
            return "fail", "M-5/role-not-covered"
        data = set(sv[4])
        for e in exposed:
            if e["data"] not in data:
                return "fail", "M-5/data-not-covered"
        max_level = max([e["level"] for e in exposed], default=0)
        read_levels = [a[3] for a in acts if a[1] == 2 and a[3] is not None]
        if not any(l >= max_level for l in read_levels):
            return "fail", "M-5/read-level-not-covered"
        return "ok", ""

    def _grant_standing(self, g, offer, acceptance, item, terms_dig,
                        stage_i, role, exposed, nodes, verdicts, phase,
                        for_roster=False):
        """Evaluate a grant's standing and match for an acceptance.

        Returns CheckResult (value pass/fail/unknown) with reason.
        """
        g = self.node_of(g)
        count = g.h[17]
        if count not in (1, 3):
            return _fail("M-5/no-positive-grant", [])
        if count == 1:
            tm = self._grant_target_matches(g, item, terms_dig, stage_i,
                                            role, acceptance.h[5])
            if tm == "missing":
                return _fail("M-5/target-missing", [])
            if tm == "wrong":
                return _fail("M-5/wrong-target", [])
        sm, sr = self._grant_scope_matches(g, item, terms_dig, stage_i, role,
                                           acceptance.h[5], exposed, offer)
        if sm != "ok":
            if for_roster:
                return _fail("M-5/no-positive-grant", [])
            return _fail(sr, [])
        # granter must be offer signer for Own
        source = g.h[18]
        if source == ZERO32:
            if g.h[5] != offer.h[5]:
                if for_roster:
                    return _fail("M-5/no-positive-grant", [])
                return _fail("M-5/not-own-granter", [])
            # own data L0/L1
            for e in exposed:
                if e["level"] > 1:
                    if for_roster:
                        return _fail("M-5/no-positive-grant", [])
                    return _fail("M-5/not-own-data-level", [])
        else:
            src = self.universe.get(source)
            if src is None:
                return _unknown("M-5/source-missing", [source])
            if src.type_name != "grant":
                return _fail("M-5/source-invalid", [])
            src = self.node_of(src)
            st = self._grant_standing(src, offer, acceptance, item, terms_dig,
                                      stage_i, role, exposed, nodes, verdicts,
                                      phase, for_roster)
            if st.value != PASS:
                if for_roster:
                    return _fail("M-5/no-positive-grant", [])
                return st
            if src.h[16] != g.h[5]:
                return _fail("M-5/source-scope-broadened", [])
        # granter binding verified
        ok, why = self._binding_verified_for_record(g.rec, g.h[5])
        if not ok:
            if why == "missing":
                return _unknown("M-5/binding-missing", [])
            return _fail("M-5/binding-invalid", [])
        # lifetime until
        life = g.h[20]
        if life is not None:
            lv = life.values
            if lv[1] == 1:
                clock = lv[2]
                point = lv[3]
                if clock is None or point is None:
                    return _unknown("M-5/lifetime-unplaced", [])
                order = self._placement_eval(acceptance.rec, clock, point)
                if order == "both":
                    return _unknown("M-5/placement-conflict", [])
                if order == "after":
                    return _fail("M-5/lifetime-expired", [])
                if order is None:
                    return _unknown("M-5/lifetime-unplaced", [])
        # withdrawal of the grant in act's history
        for w in self.universe.values():
            if w.type_name != "withdrawal":
                continue
            if w.header.values[16] != g.digest:
                continue
            if w.digest in acceptance.history:
                return _fail("M-5/withdrawn", [])
            # one whose own history holds the act has no effect
            if acceptance.digest in self.history(w):
                continue
            if for_roster:
                return _fail("M-5/no-positive-grant", [])
            return _fail("M-5/withdrawal-conflict", [],
                         outside=not self._entry_in_history(w, acceptance.rec))
        # single allow consumption
        if count == 1:
            uses = []
            for n in nodes.values():
                if n.type != "acceptance" or n.digest == acceptance.digest:
                    continue
                if not n.rec.body_raw:
                    continue
                if g.digest not in n.b[4].values[2]:
                    continue
                if self._grant_target_matches(g, item, terms_dig, stage_i,
                                              role, n.h[5]) != "ok":
                    continue
                uses.append(n)
            for u in uses:
                if u.digest in acceptance.history:
                    return _fail("M-5/single-use-consumed", [])
                if acceptance.digest not in u.history:
                    return _fail("M-5/single-use-unordered", [],
                                 outside=True)
        return _ok()

    def _single_refusal_bars(self, acceptance, item, terms_dig, stage_i, role):
        target_key = acceptance.h[5]
        for g0 in list(self.universe.values()):
            if g0.type_name != "grant":
                continue
            if g0.header.values[17] != 2:
                continue
            if g0.digest not in acceptance.history:
                continue
            if g0.body is None:
                continue
            g = self.node_of(g0)
            tm = self._grant_target_matches(g, item, terms_dig, stage_i, role,
                                            target_key)
            if tm == "ok":
                return True
        return False

    def _policies_match(self, origin, terms, trust):
        hdr_pols = []
        for p in origin.h[16]:
            pv = p.values
            hdr_pols.append({"id": pv[1], "version": pv[2], "digest": pv[3]})
        if not hdr_pols:
            return _ok()
        # cited policies must appear in terms 12
        tsig = {(p["id"], p["version"], p["digest"]) for p in terms["policies"]}
        for p in hdr_pols:
            if (p["id"], p["version"], p["digest"]) not in tsig:
                return _fail("M-5/policy-mismatch", [])
        if not trust.pins:
            return _unknown("M-5/policy-pins-missing", [])
        for p in hdr_pols:
            pins = [pin for pin in trust.pins
                    if pin["id"] == p["id"] and pin["version"] == p["version"]]
            if not pins:
                return _unknown("M-5/policy-pin-missing", [])
            if not any(pin["digest"] == p["digest"] for pin in pins):
                return _fail("M-5/policy-mismatch", [])
        return _ok()

    def check_M5_noroster(self, a, nodes, origin, terms, offer, phase,
                          verdicts):
        if not a.rec.body_raw:
            return CheckResult(UNKNOWN, "M-5/body-missing", [a.h[11]])
        if offer is None:
            return CheckResult(UNKNOWN, "M-5/offer-missing", [a.h[16]])
        if not offer.rec.body_raw:
            return CheckResult(UNKNOWN, "M-5/offer-body-missing",
                               [offer.h[11]])
        if terms is None:
            return CheckResult(UNKNOWN, "M-5/terms-missing", [])
        stage_i = offer.b[2]
        if stage_i >= len(terms["stages"]):
            return _fail("M-5/stage-range", [])
        stage = terms["stages"][stage_i]
        ot_node = offer.b[4]
        if ot_node is None:
            return _fail("M-5/offer-terms-missing", [])
        ot = _offer_terms(ot_node)
        comp = self._offer_terms_compliant(ot, terms, offer, stage)
        if comp.value == FAIL:
            return comp
        # acceptance cites offer terms digest with checking 1
        ot_raw = offer.rec.body.meta[4].raw_value
        want = offer_terms_digest(bytes(ot_raw))
        if a.b[6] is None:
            return _fail("M-5/offer-terms-missing", [])
        if a.b[6] != want:
            return _fail("M-5/offer-terms-digest", [])
        if a.b[7] != 1:
            return _fail("M-5/checking", [])
        perm = a.b[4].values
        if perm[1] != 1:
            return _fail("M-5/permission-source", [])
        acc_grants = list(perm[2])
        offer_grants = list(offer.b[5])
        if sorted(acc_grants) != sorted(offer_grants):
            return _fail("M-5/grants-mismatch", [])
        exposed = ot["exposed"]
        # find positive grant among cited grants
        any_positive = False
        first_fail = None
        first_unknown = None
        for gd in acc_grants:
            g = nodes.get(gd)
            if g is None:
                g = self.universe.get(gd)
            if g is None:
                if first_unknown is None:
                    first_unknown = CheckResult(
                        UNKNOWN, "M-5/grant-missing", [gd])
                continue
            g = self.node_of(g)
            if g.type != "grant":
                if first_fail is None:
                    first_fail = _fail("M-5/not-a-grant", [])
                continue
            if g.h[17] == 2:
                # single refusal cited; not positive
                continue
            st = self._grant_standing(g, offer, a, a.h[3], a.h[4], stage_i,
                                      stage["role"], exposed, nodes, verdicts,
                                      phase)
            if st.value == PASS:
                any_positive = True
            elif st.value == UNKNOWN:
                if first_unknown is None:
                    first_unknown = st
            else:
                if first_fail is None:
                    first_fail = st
        if first_fail is not None:
            return first_fail
        if not any_positive:
            if first_unknown is not None:
                return first_unknown
            return _fail("M-5/no-positive-grant", [])
        # single refusal in act's history (bars even a standing positive grant)
        if self._single_refusal_bars(a, a.h[3], a.h[4], stage_i, stage["role"]):
            return _fail("M-5/single-refusal", [])
        # both bindings verified
        ok, why = self._binding_verified_for_record(offer.rec, offer.h[5])
        if not ok:
            return _unknown("M-5/binding-missing", []) if why == "missing" \
                else _fail("M-5/binding-invalid", [])
        ok, why = self._binding_verified_for_record(a.rec, a.h[5])
        if not ok:
            return _unknown("M-5/binding-missing", []) if why == "missing" \
                else _fail("M-5/binding-invalid", [])
        # policies
        if origin is not None:
            pol = self._policies_match(origin, terms, self.trust)
            if pol.value != PASS:
                return pol
        if first_unknown is not None:
            return first_unknown
        return _ok()

    # ---- X level for M-5/M-8 roster --------------------------------
    def _level_x(self, a, nodes, origin, offer, terms):
        levels = [offer.h[9], offer.h[10]]
        if origin is not None:
            levels += [origin.h[9], origin.h[10]]
        if terms is not None and terms["envelope"] is not None:
            lim = terms["envelope"]["limits"]
            for d in _limit_disclosure(lim):
                levels.append(d["level"])
        if a.b is not None:
            for gd in a.b[4].values[2]:
                g = nodes.get(gd) or self.universe.get(gd)
                gt = g.type if isinstance(g, ItemNode) else getattr(g, "type_name", None)
                if g is None or gt != "grant":
                    continue
                g = self.node_of(g)
                if g.rec.body is None:
                    continue
                for act in g.b[2].values[3]:
                    av = act.values
                    if av[1] == 2 and av[3] is not None:
                        levels.append(av[3])
        return max(levels) if levels else 0

    # ---- M-5 roster --------------------------------------------------
    def check_M5_roster(self, a, nodes, origin, terms, offer, phase, verdicts):
        if not a.rec.body_raw:
            return CheckResult(UNKNOWN, "M-5/body-missing", [a.h[11]])
        if offer is None:
            return CheckResult(UNKNOWN, "M-5/offer-missing", [a.h[16]])
        if terms is None:
            return CheckResult(UNKNOWN, "M-5/terms-missing", [])
        if origin is None:
            return CheckResult(UNKNOWN, "M-5/offer-missing", [])
        stage_i = offer.b[2]
        if stage_i >= len(terms["stages"]):
            return _fail("M-5/stage-range", [])
        stage = terms["stages"][stage_i]
        # 1 same roster issuer/id
        def r8(n):
            if n is None:
                return None, None
            rs = n.h[8].values
            return rs[2], rs[3]
        ri = r8(a)
        if ri != r8(offer) or ri != r8(origin):
            return _fail("M-5/roster-differs", [])
        # 2 source 2 and grants equal, no single refusal
        perm = a.b[4].values
        if perm[1] != 2:
            return _fail("M-5/source-mismatch", [])
        if sorted(perm[2]) != sorted(offer.b[5]):
            return _fail("M-5/grants-mismatch", [])
        if self._single_refusal_bars(a, a.h[3], a.h[4], stage_i, stage["role"]):
            return _fail("M-5/single-refusal", [])
        # 3 entry held and passes stage A
        ck = self._hdr8_key(a.rec)
        entry = None
        for cand in self.trust.roster_records:
            if cand.type_name == "roster" and self._hdr8_key(cand) == ck:
                entry = cand
                break
        if entry is None:
            rs = a.h[8].values
            return CheckResult(UNKNOWN, "M-5/roster-entry-missing",
                               [rs[5]])
        entry = self.node_of(entry)
        st = self._entry_is_authenticated(entry, self)
        if st.value == FAIL:
            return st
        if st.value == UNKNOWN:
            return st
        # 4 authority
        source = entry.body.values[5] if entry.body is not None else ZERO32
        if source != ZERO32:
            grant = self.universe.get(source)
            if grant is None:
                return CheckResult(UNKNOWN, "M-5/source-missing", [source])
            if source not in perm[2]:
                return _fail("M-5/source-not-cited", [])
            if grant.type_name != "grant":
                return _fail("M-5/no-positive-grant", [])
            grant = self.node_of(grant)
            bok, bwhy = self._binding_verified_for_record(grant.rec,
                                                          grant.h[5])
            if not bok:
                if bwhy == "missing":
                    return CheckResult(UNKNOWN,
                                       "M-5/source-binding-unresolved", [])
                return _fail("M-5/binding-invalid", [])
            ot_node = offer.b[4]
            exposed = _offer_terms(ot_node)["exposed"] if ot_node else []
            gst = self._grant_standing(grant, offer, a, a.h[3], a.h[4],
                                       stage_i, stage["role"], exposed, nodes,
                                       verdicts, phase, for_roster=True)
            if gst.value == UNKNOWN:
                return gst
            if gst.value == FAIL:
                return _fail("M-5/no-positive-grant", [])
        # 5 role
        role_nodes = entry.body.values[4] if entry.body is not None else []
        role_node = None
        for rn in role_nodes:
            if rn.values[1] == stage["role"]:
                role_node = rn
                break
        if role_node is None:
            return _fail("M-5/role-not-held", [])
        # 6 level
        X = self._level_x(a, nodes, origin, offer, terms)
        if X > role_node.values[2]:
            return _fail("M-5/level-above-role", [])
        # 7 conditions
        for ec in role_node.values[3]:
            ev = ec.values
            for sc in stage["conditions"]:
                if sc["name"] == ev[1] and sc["value"] != ev[3]:
                    return _fail("M-5/condition-contradicted", [])
        # 8 time and contradiction
        est = self.verify_entry(entry, a.rec, a.h[5])
        if est.value == FAIL:
            return est
        if est.value == UNKNOWN:
            return est
        # 9 binding
        bd = a.h[6]
        binding = self.find_binding(bd, a.h[5], a.rec)
        if binding is None:
            return CheckResult(UNKNOWN, "M-5/binding-missing", [])
        binding = self.node_of(binding)
        # names this roster and entry
        brs = binding.h[8].values
        ars = a.h[8].values
        if brs[1] != 1 or tuple(brs[i] for i in (2, 3, 4, 5, 6)) != \
                tuple(ars[i] for i in (2, 3, 4, 5, 6)):
            return _fail("M-5/binding-differs", [])
        facts = binding.b[2]
        principal_fact = facts[1].values
        if principal_fact[1] is None or \
                principal_fact[1] != entry.h[17].encode("ascii"):
            return _fail("M-5/binding-differs", [])
        # 10 policies
        pol = self._policies_match(origin, terms, self.trust)
        if pol.value != PASS:
            return pol
        return _ok()

    # ---- M-6 ---------------------------------------------------------
    def check_M6(self, a, nodes, validity, verdicts):
        o = self._offer_from(a, nodes)
        if o is None:
            return CheckResult(UNKNOWN, "M-6/offer-missing", [a.h[16]])
        hist = a.history
        # closure?
        for d in hist:
            if d == a.digest:
                continue
            n = nodes.get(d)
            if n is None:
                continue
            if n.type == "closure":
                st = validity.get(d)
                if st == "valid":
                    return _fail("M-6/closed", [])
                if st == "undetermined":
                    return CheckResult(UNKNOWN,
                                       "M-6/closure-undetermined", [d])
        # other acceptance of same offer
        for d in hist:
            if d == a.digest:
                continue
            n = nodes.get(d)
            if n is None or n.type != "acceptance":
                continue
            if n.h[16] != o.digest:
                continue
            st = validity.get(d)
            if st == "undetermined":
                return CheckResult(UNKNOWN,
                                   "M-6/other-acceptance-undetermined", [d])
            v = verdicts.get(d)
            if v in ("accepted", "mismatch"):
                return _fail("M-6/already-accepted", [])
            if v == "pending":
                return CheckResult(UNKNOWN,
                                   "M-6/other-acceptance-undetermined", [d])
        # valid refusal/release by receiver
        for d in hist:
            if d == a.digest:
                continue
            n = nodes.get(d)
            if n is None or n.type not in ("refusal", "release"):
                continue
            if n.h[16] != o.digest:
                continue
            if n.h[5] != o.h[19]:
                continue
            if validity.get(d) == "valid":
                return _fail("M-6/offer-closed", [])
            if validity.get(d) == "undetermined":
                return CheckResult(UNKNOWN, "M-6/offer-state-undetermined",
                                   [d])
        if not o.rec.body_raw or not a.rec.body_raw:
            return _ok()
        return _ok()

    # ---- M-8 ---------------------------------------------------------
    def check_M8(self, a, nodes, origin, terms, offer):
        if offer is None:
            return CheckResult(UNKNOWN, "M-8/offer-missing", [a.h[16]])
        if not offer.rec.body_raw:
            return CheckResult(UNKNOWN, "M-8/offer-terms-missing",
                               [offer.h[11]])
        if origin is None or terms is None:
            return CheckResult(UNKNOWN, "M-8/terms-missing", [])
        stage_i = offer.b[2]
        if stage_i >= len(terms["stages"]):
            return _fail("M-8/stage-range", [])
        roster_kind = a.h[8].values[1]
        if roster_kind == 2:
            return CheckResult(UNKNOWN, "M-8/roster-unsupported", [])
        if roster_kind == 1:
            F = terms["stages"][stage_i]["floor"]
            X = self._level_x(a, nodes, origin, offer, terms)
            D = self._floor_for_level(X)
            od = self._grade_evidence(offer.h[5], offer.rec, F)
            if od.value == FAIL:
                return _fail("M-8/floor-not-met", [])
            ad_need = max(F, D)
            ad = self._grade_evidence(a.h[5], a.rec, ad_need)
            if od.value == UNKNOWN and ad.value == PASS:
                return od
            if ad.value == FAIL:
                return _fail("M-8/floor-not-met", [])
            if ad.value == UNKNOWN:
                return ad
            if od.value == UNKNOWN:
                return od
            return _ok()
        # no roster
        ot_node = offer.b[4]
        if ot_node is None:
            return CheckResult(UNKNOWN, "M-8/offer-terms-missing",
                               [offer.h[11]])
        ot = _offer_terms(ot_node)
        levels = [offer.h[9], offer.h[10], origin.h[9], origin.h[10]]
        for e in ot["exposed"]:
            levels.append(e["level"])
        lim = ot["limits"]
        for d in _limit_disclosure(lim):
            levels.append(d["level"])
        if terms["envelope"] is not None:
            elim = terms["envelope"]["limits"]
            for d in _limit_disclosure(elim):
                levels.append(d["level"])
        X = max(levels) if levels else 0
        D = self._floor_for_level(X)
        od = self._grade_evidence(offer.h[5], offer.rec, 1)
        if od.value == FAIL:
            return _fail("M-8/floor-not-met", [])
        ad = self._grade_evidence(a.h[5], a.rec, max(1, D))
        if ad.value == FAIL:
            return _fail("M-8/floor-not-met", [])
        if ad.value == UNKNOWN:
            return ad
        if od.value == UNKNOWN:
            return od
        return _ok()

    # ---- validity per record type -----------------------------------
    def record_validity(self, n, origin, terms, terms_dig, nodes, phase,
                        verdicts, validity, own_phase=False):
        rec = n.rec
        t = n.type
        if self.cross_item(rec):
            return ("invalid", t + "/cross-item", [])
        # roster regression
        reg = self._roster_regression(rec)
        if reg:
            return ("invalid", t + "/" + reg, [])
        if t == "origin":
            if not rec.body_raw:
                return ("undetermined", "origin/body-missing", [])
            if not rec.body.meta[2].raw_value and terms is None:
                return ("undetermined", "origin/terms-mismatch", [])
            terms_raw = bytes(rec.body.meta[2].raw_value)
            computed = terms_digest(terms_raw)
            if n.h[4] != computed:
                return ("invalid", "origin/terms-mismatch", [])
            roster_kind = n.h[8].values[1]
            if roster_kind == 0 and terms["owner"]["kind"] != 1:
                return ("invalid", "origin/owner-not-reporter", [])
            # policies
            hdr_pols = []
            for p in n.h[16]:
                pv = p.values
                hdr_pols.append((pv[1], pv[2], pv[3]))
            tsig = {(p["id"], p["version"], p["digest"])
                    for p in terms["policies"]}
            for p in hdr_pols:
                if p not in tsig:
                    return ("invalid", "origin/policy-not-in-terms", [])
            if hdr_pols:
                if not self.trust.pins:
                    return ("invalid", "origin/policy-pins-missing", [])
                for pid, pver, pdig in hdr_pols:
                    pins = [pin for pin in self.trust.pins
                            if pin["id"] == pid and pin["version"] == pver]
                    if not pins:
                        return ("invalid", "origin/policy-pin-missing", [])
                    if not any(pin["digest"] == pdig for pin in pins):
                        return ("invalid", "origin/policy-mismatch", [])
            # origin floor via grade evidence
            base_floor = 1
            if terms["envelope"] is None or (
                    terms["dangerous"]["categories"] and
                    terms["dangerous"]["decider"] is not None):
                base_floor = 3
            need = base_floor
            if roster_kind == 1:
                need = max(base_floor, self._floor_for_level(
                    max(n.h[9], n.h[10])))
            if need > 0:
                ge = self._grade_evidence(n.h[5], rec, need)
                if ge.value == FAIL:
                    return ("invalid", "origin/binding-invalid", [])
                if ge.value == UNKNOWN:
                    return ("undetermined", "origin/binding-missing", [])
            return ("valid", "", [])
        if t == "offer":
            if self._not_after_closure(rec, validity):
                return ("invalid", "offer/after-closure", [])
            if not rec.body_raw:
                return ("undetermined", "offer/body-missing", [n.h[11]])
            if origin is None:
                return ("invalid", "offer/origin-missing", [])
            if sum(1 for x in nodes.values() if x.type == "origin") > 1:
                return ("invalid", "offer/multiple-origins", [])
            if terms is None:
                return ("undetermined", "offer/terms-missing", [])
            if n.h[4] != terms_dig:
                return ("invalid", "offer/terms-mismatch", [])
            if n.h[18] != n.h[5]:
                return ("invalid", "offer/prior-not-signer", [])
            if n.h[19] == n.h[5]:
                return ("invalid", "offer/receiver-is-signer", [])
            stage_i = n.b[2]
            if stage_i >= len(terms["stages"]):
                return ("invalid", "offer/stage-out-of-range", [])
            stage = terms["stages"][stage_i]
            if n.b[3] != stage["role"]:
                return ("invalid", "offer/terms-mismatch", [])
            if n.h[16] == 2:  # return
                if terms["owner"]["kind"] != 1:
                    return ("invalid", "offer/owner-unavailable", [])
                owner_key = origin.h[5]
                if n.h[19] != owner_key:
                    return ("invalid", "offer/return-not-owner", [])
                pt = n.h[20]
                if pt is None:
                    return ("invalid", "offer/return-point", [])
                pts = terms["points"] or []
                if not any(p["name"] == pt and p["return"] == 1 for p in pts):
                    return ("invalid", "offer/return-point", [])
            # basis
            bd = n.h[17]
            basis = nodes.get(bd)
            if basis is None:
                return ("undetermined", "offer/basis-missing", [bd])
            bst = validity.get(bd)
            if bst == "invalid" or (basis.type == "acceptance" and
                                    verdicts.get(bd) == "rejected"):
                return ("invalid", "offer/basis-rejected", [])
            if basis.type == "origin":
                if basis.digest != origin.digest:
                    return ("invalid", "offer/basis-invalid", [])
                base_sign = basis.h[5]
            elif basis.type == "acceptance":
                if bst == "undetermined":
                    return ("undetermined", "offer/basis-undetermined", [])
                bv = verdicts.get(bd)
                if bv is None:
                    return ("undetermined", "offer/basis-undetermined", [])
                if bv == "pending":
                    return ("undetermined", "offer/basis-pending", [])
                if bv == "rejected":
                    return ("invalid", "offer/basis-rejected", [])
                base_sign = basis.h[5]
            else:
                return ("invalid", "offer/basis-invalid", [])
            if base_sign != n.h[5]:
                return ("invalid", "offer/signer-not-assignee", [])
            return ("valid", "", [])
        if t == "acceptance":
            if self._not_after_closure(rec, validity):
                return ("invalid", "acceptance/after-closure", [])
            o = nodes.get(n.h[16])
            if o is None:
                return ("invalid", "acceptance/offer-missing", [n.h[16]])
            if o.h[3] != n.h[3]:
                return ("invalid", "acceptance/offer-mismatch", [])
            # missing direct citations other than offer
            for d in n.citations:
                if d not in self.universe:
                    return ("undetermined", "acceptance/history-missing", [d])
            return ("valid", "", [])
        if t in ("refusal", "release", "release-request"):
            if self._not_after_closure(rec, validity):
                return ("invalid", t + "/after-closure", [])
            o = nodes.get(n.h[16])
            if o is None or o.type != "offer":
                return ("invalid", t + "/offer-missing", [n.h[16]])
            if o.h[3] != n.h[3] or o.h[4] != n.h[4]:
                return ("invalid", t + "/offer-mismatch", [])
            if t == "release-request":
                if n.h[5] != o.h[5]:
                    return ("invalid", "release-request/not-issuer", [])
                return ("valid", "", [])
            if n.h[5] != o.h[19]:
                return ("invalid", t + "/not-receiver", [])
            if t == "release":
                req_d = n.h[17]
                if req_d is not None and req_d != ZERO32:
                    req = nodes.get(req_d)
                    if req is None:
                        return ("invalid", "release/request-missing", [req_d])
                    if req.type != "release-request" or \
                            req.h[16] != o.digest:
                        return ("invalid", "release/request-mismatch", [])
                    rst = validity.get(req_d)
                    if rst == "invalid":
                        return ("invalid", "release/request-invalid", [])
                    if rst == "undetermined":
                        return ("undetermined", "release/request-undetermined",
                                [req_d])
            # offer open in history
            hist = n.history
            for d in hist:
                if d == n.digest:
                    continue
                x = nodes.get(d)
                if x is None:
                    continue
                if x.type == "closure" and validity.get(d) == "valid":
                    return ("invalid", t + "/closed", [])
                if x.type in ("refusal", "release") and x.h[16] == o.digest \
                        and x.h[5] == o.h[19] and validity.get(d) == "valid":
                    return ("invalid", t + "/offer-closed", [])
                if x.type == "acceptance" and x.h[16] == o.digest:
                    v = verdicts.get(d)
                    if v in ("accepted", "mismatch"):
                        return ("invalid", t + "/already-accepted", [])
                    if v == "pending" or validity.get(d) == "undetermined":
                        return ("undetermined",
                                t + "/other-acceptance-undetermined", [d])
            if validity.get(o.digest) in ("invalid", "undetermined"):
                return ("undetermined", t + "/offer-state-undetermined", [])
            return ("valid", "", [])
        if t == "completion":
            if self._not_after_closure(rec, validity):
                return ("invalid", "completion/after-closure", [])
            if not rec.body_raw:
                return ("undetermined", "completion/history-missing", [])
            if origin is None:
                return ("invalid", "completion/no-origin", [])
            bd = n.h[16]
            basis = nodes.get(bd)
            if basis is None:
                return ("undetermined", "completion/basis-missing", [bd])
            bst = validity.get(bd)
            if bst == "invalid":
                return ("invalid", "completion/basis-invalid", [])
            if bst == "undetermined":
                return ("undetermined", "completion/basis-undetermined", [bd])
            if basis.type != "acceptance":
                return ("invalid", "completion/basis-invalid", [])
            bv = verdicts.get(bd)
            if bv is None:
                return ("undetermined", "completion/basis-undetermined", [bd])
            if bv == "pending":
                return ("undetermined", "completion/basis-undetermined", [bd])
            if bv == "rejected":
                return ("invalid", "completion/basis-invalid", [])
            # settled assignee from history
            pos = self._assignee_over_history(n, nodes, verdicts)
            if pos is None:
                return ("undetermined", "completion/position-undetermined", [])
            if pos != n.h[5]:
                return ("invalid", "completion/not-assignee", [])
            if n.h[5] != basis.h[5]:
                return ("invalid", "completion/basis-invalid", [])
            return ("valid", "", [])
        if t == "report":
            if self._not_after_closure(rec, validity):
                return ("invalid", "report/after-closure", [])
            if origin is None:
                return ("invalid", "report/no-origin", [])
            if terms is None:
                return ("undetermined", "report/terms-missing", [])
            # basis
            bd = n.h[17]
            basis = nodes.get(bd)
            if basis is None:
                return ("undetermined", "report/basis-missing", [bd])
            bst = validity.get(bd)
            if bst == "invalid":
                return ("invalid", "report/basis-invalid", [])
            if bst == "undetermined":
                return ("undetermined", "report/basis-undetermined", [bd])
            if basis.type == "acceptance":
                bv = verdicts.get(bd)
                if bv == "pending":
                    return ("undetermined", "report/basis-undetermined", [bd])
                if bv == "rejected":
                    return ("invalid", "report/basis-invalid", [])
            pos = self._assignee_over_history(n, nodes, verdicts)
            if pos is None:
                return ("undetermined", "report/position-undetermined", [])
            if pos != n.h[5]:
                return ("invalid", "report/not-assignee", [])
            pt = n.h[16]
            allowed = {"outside-envelope"}
            if terms["points"] is None:
                allowed.add("completion")
            else:
                allowed.update(p["name"] for p in terms["points"])
            if pt not in allowed:
                return ("invalid", "report/bad-point", [])
            return ("valid", "", [])
        if t == "closure":
            if self._not_after_closure(rec, validity):
                return ("invalid", "closure/after-closure", [])
            if origin is None:
                return ("invalid", "closure/no-origin", [])
            if terms is None:
                return ("undetermined", "closure/terms-missing", [])
            bd = n.h[17]
            basis = nodes.get(bd)
            if basis is None:
                return ("undetermined", "closure/basis-missing", [bd])
            bst = validity.get(bd)
            if bst == "invalid":
                return ("invalid", "closure/basis-invalid", [])
            if bst == "undetermined":
                return ("undetermined", "closure/basis-undetermined", [bd])
            bv = verdicts.get(bd)
            if basis.type == "acceptance":
                if bv == "pending":
                    return ("undetermined", "closure/basis-undetermined", [bd])
            # owner
            if terms["owner"]["kind"] != 1:
                return ("invalid", "closure/owner-unavailable", [])
            owner = origin.h[5]
            if n.h[5] == owner:
                # case (a)
                if basis.type == "acceptance" and bv == "accepted":
                    bo = nodes.get(basis.h[16])
                    if bo is not None and bo.h[16] == 2:
                        pt = bo.h[20]
                        pts = terms["points"] or []
                        if any(p["name"] == pt and p["return"] == 1
                               for p in pts):
                            return ("valid", "", [])
                if basis.type == "report" and bst == "valid":
                    return ("valid", "", [])
                return ("invalid", "closure/basis-not-qualifying", [])
            pos = self._assignee_over_history(n, nodes, verdicts)
            if pos is None:
                return ("undetermined", "closure/position-undetermined", [])
            if n.h[5] == pos:
                if terms["points"] is None:
                    return ("invalid", "closure/report-points-required", [])
                if len(terms["points"]) > 0:
                    return ("invalid", "closure/report-points-exist", [])
                if basis.type != "completion" or bst != "valid":
                    if basis.type == "completion" and bst in ("undetermined",
                                                              "invalid"):
                        if bst == "undetermined":
                            return ("undetermined",
                                    "closure/basis-undetermined", [bd])
                        return ("invalid", "closure/basis-invalid", [])
                    return ("invalid", "closure/basis-not-qualifying", [])
                if basis.h[5] != n.h[5]:
                    return ("invalid", "closure/completion-not-own", [])
                return ("valid", "", [])
            return ("invalid", "closure/not-assignee", [])
        # standing records that can appear in bundle
        if t == "binding":
            if not self._binding_struct_valid(rec):
                return ("invalid", "binding/history-missing", [])
            return ("valid", "", [])
        if t == "grant" or t == "withdrawal":
            return ("valid", "", [])
        return ("valid", "", [])

    def _assignee_over_history(self, rec, nodes, verdicts):
        """Previous/current assignee at rec over its declared history."""
        origin = None
        for d in rec.history if isinstance(rec.history, set) else []:
            pass
        # find origin in history among nodes
        recs = [n for d, n in nodes.items() if d in rec.history]
        origins = [n for n in recs if n.type == "origin"]
        if not origins:
            return None
        # choose origin with smallest digest deterministically
        origin = sorted(origins, key=lambda n: n.digest)[0]
        order = sorted(recs, key=lambda n: (len(n.history),
                                            n.digest))
        assignee = origin.h[5]
        for n in order:
            if n.type == "acceptance" and verdicts.get(n.digest) in (
                    "accepted", "mismatch"):
                if n.digest == rec.digest:
                    continue
                assignee = n.h[5]
        return assignee

    # ---- acceptance checks ------------------------------------------
    def compute_checks(self, a, nodes, origin, terms, terms_dig, phase,
                       verdicts, validity, local_checks=None,
                       recompute_m26=False):
        o = self._offer_from(a, nodes)
        if local_checks is not None and recompute_m26:
            checks = {k: v.clone() for k, v in local_checks.items()}
            checks["M-2"] = self.check_M2(a, nodes, origin, validity, verdicts)
            checks["M-6"] = self.check_M6(a, nodes, validity, verdicts)
            return checks
        checks = {}
        checks["M-1"] = self.check_M1(a, nodes, origin, terms, phase)
        checks["M-2"] = self.check_M2(a, nodes, origin, validity, verdicts)
        checks["M-3"] = self.check_M3(a, nodes, validity)
        checks["M-4"] = self.check_M4(a, nodes, origin, terms, validity)
        if a.h[8].values[1] == 1:
            checks["M-5"] = self.check_M5_roster(
                a, nodes, origin, terms, o, phase, verdicts)
        elif a.h[8].values[1] == 2:
            checks["M-5"] = CheckResult(UNKNOWN,
                                        "M-5/task-roster-unavailable", [])
        else:
            checks["M-5"] = self.check_M5_noroster(
                a, nodes, origin, terms, o, phase, verdicts)
        checks["M-6"] = self.check_M6(a, nodes, validity, verdicts)
        checks["M-7"] = CheckResult("deferred", "M-7/deferred", [],
                                    False, "verdict")
        checks["M-8"] = self.check_M8(a, nodes, origin, terms, o)
        return checks

    def precedence(self, checks, reliance=False, fork_mismatch=False,
                   local=False):
        if fork_mismatch:
            return "mismatch", 3
        m7 = checks["M-7"]
        if not local:
            if m7.value == "fail":
                return "mismatch", 3
            if m7.value == "unavailable":
                # pending unless a fail check outranks it
                pass
        # mismatch by reliance + fail outside
        outside_fail = False
        inside_fail = False
        unknown = False
        for name in ("M-1", "M-2", "M-3", "M-4", "M-5", "M-6", "M-8"):
            r = checks[name]
            if r.value == FAIL:
                if r.outside:
                    outside_fail = True
                else:
                    inside_fail = True
            elif r.value == UNKNOWN:
                unknown = True
        if reliance and outside_fail:
            return "mismatch", 3
        if inside_fail:
            return "rejected", 0
        if unknown:
            return "pending", 0
        if outside_fail:
            return "pending", 0
        if not local and m7.value == "unavailable":
            return "pending", 0
        # all pass and M-7 pass/deferred
        return "accepted", 0

    # ---- own-history fork analysis ----------------------------------
    def _derive_position(self, subset_nodes, verdicts, origin_rec, fork_info=None):
        if fork_info is not None:
            return {
                "keys": fork_info["keys"],
                "kind": "candidates",
                "last_common": fork_info["last_common"],
                "reason": "",
            }
        if origin_rec is None:
            return {"keys": [], "kind": "unavailable",
                    "last_common": "", "reason": "origin/missing"}
        assignee = origin_rec.h[5] if hasattr(origin_rec, "h") \
            else origin_rec.header.values[5]
        order = sorted(subset_nodes.values(),
                       key=lambda n: (len(n.history), n.digest))
        for n in order:
            if n.type == "acceptance" and verdicts.get(n.digest) == "accepted":
                assignee = n.h[5]
        return {"keys": [assignee.hex()], "kind": "assignee",
                "last_common": "", "reason": ""}

    def evaluate_subset(self, target_a, nodes, origin, terms, terms_dig):
        """Evaluate local verdicts for the item records in target_a.history."""
        sub_digests = {d for d in target_a.history if d in nodes}
        sub = {d: nodes[d] for d in sub_digests}
        verdicts = {}
        validity = {}
        checks_map = {}
        order = sorted(sub.values(), key=lambda n: (len(n.history), n.digest))
        orig_sub = None
        for n in order:
            if n.type == "origin":
                orig_sub = n
        for n in order:
            # subset validity: pass subset indicator via temporary history
            st, reason, missing = self.record_validity(
                n, orig_sub, terms if orig_sub else terms, terms_dig, sub,
                "local", verdicts, validity, own_phase=True)
            validity[n.digest] = st
            if n.type == "acceptance":
                # temporarily restrict nodes? check_M5 uses nodes for single-use
                # We pass sub via a shallow swap through check helpers below.
                saved = self._nodes_override
                self._nodes_override = sub
                try:
                    checks = self.compute_checks(
                        n, sub, orig_sub, terms, terms_dig, "local",
                        verdicts, validity)
                finally:
                    self._nodes_override = saved
                checks_map[n.digest] = checks
                v, cls = self.precedence(checks, reliance=False,
                                         fork_mismatch=False, local=True)
                verdicts[n.digest] = v
        return verdicts, validity, checks_map

    # ---- main check -------------------------------------------------
    def run(self):
        # items
        items = {}
        for rec in self.bundle.records.values():
            if rec.type_name not in ITEM_TYPES:
                continue
            item = rec.header.values[3]
            items.setdefault(item, {})[rec.digest] = rec
        # nodes per item
        item_nodes = {}
        for item, recmap in items.items():
            d = {}
            for dig, rec in recmap.items():
                hist = self.history(rec)
                d[dig] = ItemNode(rec, item, hist, self.citations(rec),
                                  self.direct_missing(rec))
            item_nodes[item] = d

        results = []
        all_comparisons = []
        all_alignment = []
        alignment_fail = False
        self._nodes_override = None
        orig_prec = self.precedence
        # monkey-patch helper to pass sub nodes override into check_M5
        # (we implement explicitly by checking attribute in check_M5 calls)
        for item_id in sorted(item_nodes.keys()):
            nodes = item_nodes[item_id]
            origin, terms, terms_dig = self._terms_for_item(nodes)
            origin_rec = origin.rec if origin is not None else None
            # local topo order
            order = sorted(nodes.values(),
                           key=lambda n: (len(n.history), n.digest))
            acceptances = [n for n in order if n.type == "acceptance"]

            # own-history verdicts
            own_verdict = {}
            own_checks = {}
            for a in acceptances:
                # evaluate subset with nodes override for single-use
                old = self._nodes_override
                # evaluate_subset uses explicit sub in calls; we handle
                # override in check_M5_noroster via _current_nodes()
                v, val, chk = self._eval_own(a, nodes, origin, terms,
                                             terms_dig)
                own_verdict[a.digest] = v
                own_checks[a.digest] = chk
            # fork detection
            accepted_own = [a for a in acceptances
                            if own_verdict.get(a.digest) == "accepted"]
            tips = []
            for a in accepted_own:
                if not any(b is not a and a.digest in b.history
                           for b in accepted_own):
                    tips.append(a)
            fork = len(tips) >= 2
            fork_keys = []
            fork_last = ""
            fork_members = set()
            if fork:
                keys = set()
                for t in tips:
                    keys.add(t.h[5].hex())
                fork_keys = sorted(keys)
                common = None
                for t in tips:
                    hs = {d for d in t.history if d in nodes}
                    common = hs if common is None else (common & hs)
                cand = [nodes[d] for d in (common or set())]
                if cand:
                    best = max(cand, key=lambda n: (len(n.history), n.digest))
                    fork_last = best.digest.hex()
                for a in accepted_own:
                    if not all(a.digest in t.history for t in tips):
                        fork_members.add(a.digest)
            fork_info = {"keys": fork_keys, "last_common": fork_last} \
                if fork else None

            # local global phase
            l_verdict = {}
            l_checks = {}
            l_validity = {}
            for n in order:
                if n.type == "origin":
                    st, reason, missing = self.record_validity(
                        n, origin, terms, terms_dig, nodes, "local",
                        l_verdict, l_validity)
                else:
                    st, reason, missing = self.record_validity(
                        n, origin, terms, terms_dig, nodes, "local",
                        l_verdict, l_validity)
                l_validity[n.digest] = st
                if n.type == "acceptance":
                    checks = self.compute_checks(
                        n, nodes, origin, terms, terms_dig, "local",
                        l_verdict, l_validity)
                    # single-use uses all nodes naturally
                    l_checks[n.digest] = checks
                    reliance = n.digest.hex() in self.relied
                    v, cls = self.precedence(
                        checks, reliance=reliance,
                        fork_mismatch=(n.digest in fork_members), local=True)
                    l_verdict[n.digest] = v
            # local position
            local_pos = self._derive_position(nodes, l_verdict, origin_rec,
                                              fork_info)
            # owner
            owner = self._owner(nodes, origin, origin_rec)
            # after and M-7
            after_map = {}
            for a in acceptances:
                sv, _, _ = self._eval_own(a, nodes, origin, terms, terms_dig)
                after_map[a.digest] = self._after_for(
                    a, nodes, origin_rec, terms, terms_dig)
            m7_checks = {}
            per_report_results = {}
            for a in acceptances:
                m7, rows = self._eval_m7(
                    a, item_id, l_verdict[a.digest], after_map[a.digest],
                    owner, nodes)
                m7_checks[a.digest] = m7
                per_report_results[a.digest] = rows

            # final phase
            f_verdict = {}
            f_checks = {}
            f_validity = {}
            f_reasons = {}
            for n in order:
                st, reason, missing = self.record_validity(
                    n, origin, terms, terms_dig, nodes, "final",
                    f_verdict, f_validity)
                f_validity[n.digest] = st
                f_reasons[n.digest] = reason
                if n.type == "acceptance":
                    checks = self.compute_checks(
                        n, nodes, origin, terms, terms_dig, "final",
                        f_verdict, f_validity,
                        local_checks=l_checks.get(n.digest),
                        recompute_m26=True)
                    checks["M-7"] = m7_checks[n.digest]
                    f_checks[n.digest] = checks
                    reliance = n.digest.hex() in self.relied
                    v, cls = self.precedence(
                        checks, reliance=reliance,
                        fork_mismatch=(n.digest in fork_members), local=False)
                    f_verdict[n.digest] = v
            final_pos = self._derive_position(nodes, f_verdict, origin_rec,
                                              fork_info)

            # validity lists final
            invalid = []
            undetermined = []
            for n in order:
                st = f_validity.get(n.digest)
                reason = f_reasons.get(n.digest) or (n.type + "/invalid")
                if st == "invalid":
                    invalid.append({"reason": reason, "record": n.digest.hex()})
                elif st == "undetermined":
                    undetermined.append({"reason": reason,
                                         "record": n.digest.hex()})
            # Pending & state
            pending = self._pending(nodes, f_verdict, f_validity, fork_members)
            state = self._state(nodes, f_verdict, f_validity, terms, fork_members)
            # acceptances output
            acc_out = []
            for a in acceptances:
                if f_validity.get(a.digest) == "invalid":
                    continue
                relying = self._relying(a, nodes, f_validity, nodes)
                acc_obj = {
                    "after": after_map[a.digest],
                    "checks": [self._check_json(k, f_checks[a.digest][k])
                               for k in ("M-1", "M-2", "M-3", "M-4",
                                         "M-5", "M-6", "M-7", "M-8")],
                    "class": self._class_of(f_verdict[a.digest]),
                    "local": l_verdict[a.digest],
                    "record": a.digest.hex(),
                    "relying": relying,
                    "verdict": f_verdict[a.digest],
                }
                acc_out.append(acc_obj)
            acc_out.sort(key=lambda obj: canon.dumps(obj))
            id_out = item_id
            if origin is not None and origin.h[9] > self.max_level:
                id_out = "redacted:" + origin.digest.hex()
            item_obj = {
                "id": id_out,
                "reporter": origin.h[5].hex() if origin is not None else "",
                "owner": owner,
                "local": local_pos,
                "position": final_pos,
                "pending": pending,
                "state": state,
                "invalid": sorted(invalid,
                                  key=lambda o: canon.dumps(o)),
                "undetermined": sorted(undetermined,
                                       key=lambda o: canon.dumps(o)),
                "acceptances": acc_out,
            }
            results.append((item_id, id_out, item_obj, acceptances,
                            per_report_results))

        # comparisons & alignment rows across items
        comparisons = []
        alignment_rows = []
        # alignment: one row per report
        if self.report_slots:
            for idx, r in enumerate(self.report_slots, start=1):
                if r is None:
                    continue
                if not self.exchanged:
                    row = {"report": r.digest.hex(), "result": "unavailable",
                           "reason": "M-7/not-exchanged"}
                    alignment_rows.append(row)
                    continue
                if r.obj["authority"] != "checked":
                    row = {"report": r.digest.hex(), "result": "unavailable",
                           "reason": "M-7/report-suppressed"}
                    alignment_rows.append(row)
                    continue
                any_fail = False
                unavailable = False
                for (item_id, id_out, item_obj, acceptances, _) in results:
                    ritem = None
                    for cand in r.obj["items"]:
                        if cand["id"] == id_out or cand["id"] == item_id:
                            ritem = cand
                            break
                    if ritem is None:
                        unavailable = True
                        continue
                    if (ritem["local"]["kind"] != item_obj["local"]["kind"] or
                            ritem["local"]["keys"] != item_obj["local"]["keys"] or
                            sorted((p["as"], p["key"])
                                   for p in ritem["pending"]) !=
                            sorted((p["as"], p["key"])
                                   for p in item_obj["pending"]) or
                            ritem["owner"]["key"] != item_obj["owner"]["key"]):
                        any_fail = True
                if any_fail:
                    row = {"report": r.digest.hex(), "result": "fail",
                           "reason": "M-7/position-differs"}
                    alignment_fail = True
                elif unavailable:
                    row = {"report": r.digest.hex(), "result": "unavailable",
                           "reason": "M-7/item-missing"}
                else:
                    row = {"report": r.digest.hex(), "result": "pass",
                           "reason": ""}
                alignment_rows.append(row)
        # comparisons rows
        if self.report_slots:
            for idx, r in enumerate(self.report_slots, start=1):
                if r is None:
                    continue
                for (item_id, id_out, item_obj, acceptances,
                     per_report) in results:
                    for a in acceptances:
                        rows = per_report.get(a.digest, {})
                        res = rows.get(idx)
                        if res is None:
                            if not self.exchanged:
                                result = "unavailable"
                                reason = "M-7/not-exchanged"
                            else:
                                result = "unavailable"
                                reason = "M-7/report-missing"
                        else:
                            result, reason = res
                        comparisons.append({
                            "acceptance": a.digest.hex(),
                            "item": id_out,
                            "reason": reason,
                            "report": r.digest.hex(),
                            "result": result,
                        })
            comparisons.sort(key=lambda row: (self._report_index_for(
                row["report"]), row["acceptance"]))
        items_out = [x[2] for x in results]
        items_out.sort(key=lambda o: o["id"])
        return {
            "items": items_out,
            "comparisons": comparisons,
            "alignment": alignment_rows,
            "alignment_fail": alignment_fail,
        }

    def _report_index_for(self, digest_hex):
        for i, r in enumerate(self.report_slots, start=1):
            if r is not None and r.digest.hex() == digest_hex:
                return i
        return 0

    # ---- helpers used by run ----------------------------------------
    def _eval_own(self, a, nodes, origin, terms, terms_dig):
        # subset restricted evaluation
        sub = {d: nodes[d] for d in a.history if d in nodes}
        orig_sub = None
        for n in sub.values():
            if n.type == "origin":
                orig_sub = n
                break
        verdicts = {}
        validity = {}
        checks_map = {}
        order = sorted(sub.values(), key=lambda n: (len(n.history), n.digest))
        old_override = getattr(self, "_nodes_override", None)
        self._nodes_override = sub
        try:
            for n in order:
                st, reason, missing = self.record_validity(
                    n, orig_sub, terms, terms_dig, sub, "local",
                    verdicts, validity)
                validity[n.digest] = st
                if n.type == "acceptance":
                    checks = self.compute_checks(
                        n, sub, orig_sub, terms, terms_dig, "local",
                        verdicts, validity)
                    checks_map[n.digest] = checks
                    v, cls = self.precedence(checks, reliance=False,
                                             fork_mismatch=False, local=True)
                    verdicts[n.digest] = v
        finally:
            self._nodes_override = old_override
        return verdicts.get(a.digest), validity, checks_map

    def _after_for(self, a, nodes, origin_rec, terms, terms_dig):
        sub = {d: nodes[d] for d in a.history if d in nodes}
        orig_sub = None
        for n in sub.values():
            if n.type == "origin":
                orig_sub = n
                break
        verdicts = {}
        validity = {}
        order = sorted(sub.values(), key=lambda n: (len(n.history), n.digest))
        old_override = getattr(self, "_nodes_override", None)
        self._nodes_override = sub
        try:
            for n in order:
                st, reason, missing = self.record_validity(
                    n, orig_sub, terms, terms_dig, sub, "local",
                    verdicts, validity)
                validity[n.digest] = st
                if n.type == "acceptance":
                    checks = self.compute_checks(
                        n, sub, orig_sub, terms, terms_dig, "local",
                        verdicts, validity)
                    v, cls = self.precedence(checks, reliance=False,
                                             fork_mismatch=False, local=True)
                    verdicts[n.digest] = v
        finally:
            self._nodes_override = old_override
        return self._derive_position(sub, verdicts, orig_sub, None)

    def _owner(self, nodes, origin, origin_rec):
        if origin is None:
            return {"key": "", "reason": "origin/missing"}
        if origin.b is None:
            return {"key": "", "reason": "origin/body-missing"}
        terms = _terms(origin.b[2])
        if terms["owner"]["kind"] == 1:
            return {"key": origin.h[5].hex(), "reason": ""}
        # named owner unsupported
        roster_kind = origin.h[8].values[1]
        if roster_kind == 1:
            return {"key": "",
                    "reason": "unavailable: alternate owner unsupported in v1"}
        return {"key": "", "reason": "origin/owner-not-reporter"}

    def _pending(self, nodes, verdicts, validity, fork_members=None):
        pending = []
        # open offers
        for n in nodes.values():
            if n.type != "offer":
                continue
            if validity.get(n.digest) == "invalid":
                continue
            closed = False
            # acceptance accepted or mismatch closes
            for m in nodes.values():
                if m.type == "acceptance" and m.h[16] == n.digest:
                    if verdicts.get(m.digest) == "accepted" or (
                            verdicts.get(m.digest) == "mismatch" and
                            fork_members and m.digest in fork_members):
                        closed = True
                        break
            if not closed:
                for m in nodes.values():
                    if m.type in ("refusal", "release") and m.h[16] == n.digest \
                            and m.h[5] == n.h[19] and \
                            validity.get(m.digest) == "valid":
                        closed = True
                        break
            if not closed:
                pending.append(("receiver", n.h[19].hex(), n.digest.hex()))
        for n in nodes.values():
            if n.type == "acceptance" and verdicts.get(n.digest) == "pending":
                pending.append(("acceptor", n.h[5].hex(), n.digest.hex()))
        pending.sort(key=lambda x: (0 if x[0] == "receiver" else 1,
                                    bytes.fromhex(x[1]),
                                    bytes.fromhex(x[2])))
        return [{"as": p[0], "key": p[1], "record": p[2]} for p in pending]

    def _state(self, nodes, verdicts, validity, terms, fork_members=None):
        # closure
        closures = [n for n in nodes.values()
                    if n.type == "closure" and validity.get(n.digest) == "valid"]
        if closures:
            closures.sort(key=lambda n: (len(n.history), n.digest))
            out = closures[-1].h[16]
            name = {1: "satisfied", 2: "unsatisfied", 3: "abandoned"}.get(
                out, "unknown")
            return "closed-" + name
        comps = [n for n in nodes.values()
                 if n.type == "completion" and validity.get(n.digest) == "valid"]
        if comps:
            return "completed"
        for n in nodes.values():
            if n.type != "offer":
                continue
            if validity.get(n.digest) == "invalid":
                continue
            closed = False
            for m in nodes.values():
                if m.type == "acceptance" and m.h[16] == n.digest:
                    if verdicts.get(m.digest) == "accepted" or (
                            verdicts.get(m.digest) == "mismatch" and
                            fork_members and m.digest in fork_members):
                        closed = True
                        break
            if not closed:
                for m in nodes.values():
                    if m.type in ("refusal", "release") and m.h[16] == n.digest \
                            and m.h[5] == n.h[19] and \
                            validity.get(m.digest) == "valid":
                        closed = True
                        break
            if not closed:
                return "offered"
        return "open"

    def _relying(self, a, nodes, f_validity, item_nodes):
        out = set()
        for rec in list(self.bundle.records.values()):
            if rec.digest == a.digest:
                continue
            if a.digest not in self.history(rec):
                continue
            if rec.digest in item_nodes:
                st = f_validity.get(rec.digest)
                if st == "valid":
                    out.add(rec.digest.hex())
            else:
                if rec.type_name == "roster":
                    continue
                out.add(rec.digest.hex())
        if a.digest.hex() in self.relied:
            out.add(a.digest.hex())
        return sorted(out)

    def _class_of(self, verdict):
        return 3 if verdict == "mismatch" else 0

    def _check_json(self, name, r):
        if name == "M-7":
            if r.value == "deferred":
                kind, reason = "verdict", "M-7/deferred"
            elif r.value == "unavailable":
                kind, reason = "unavailable", r.reason or "M-7/unavailable"
            elif r.value == "fail":
                kind, reason = "verdict", "M-7/differs"
            else:
                kind, reason = "verdict", ""
            return {"check": name, "kind": kind, "missing": [],
                    "reason": reason, "value": r.value}
        kind = "verdict" if r.value in (PASS, FAIL) else "unavailable"
        reason = "" if r.value == PASS else r.reason
        missing = r.hex_missing() if r.value != PASS else []
        return {"check": name, "kind": kind, "missing": missing,
                "reason": reason, "value": r.value}

    # ---- M-7 and alignment per-acceptance ---------------------------
    def _eval_m7(self, a, item_id, local_verdict, after, owner, nodes):
        rows = {}
        if not self.report_slots:
            if not self.exchanged:
                return CheckResult("deferred", "M-7/deferred", [], False,
                                   "verdict"), rows
            return CheckResult("unavailable", "M-7/report-missing", [],
                               False, "unavailable"), rows
        if not self.exchanged:
            for idx in range(1, len(self.report_slots) + 1):
                rows[idx] = ("unavailable", "M-7/not-exchanged")
            return CheckResult("unavailable", "M-7/not-exchanged", [],
                               False, "unavailable"), rows
        results = []
        local_records = set(d.hex() for d in self.bundle.records.keys())
        local_bodies = set(d.hex() for d, r in self.bundle.records.items()
                           if len(r.body_raw) > 0)
        current_item_id = None
        for n in nodes.values():
            if n.type == "origin":
                current_item_id = n.rec.header.values[3]
        for idx, r in enumerate(self.report_slots, start=1):
            if r is None:
                rows[idx] = ("unavailable", "M-7/report-missing")
                results.append(("unavailable", "M-7/report-missing",
                                r))
                continue
            res = self._m7_one(r, a, current_item_id, local_verdict,
                               after, owner, local_records, local_bodies)
            rows[idx] = res
            results.append((res[0], res[1], r))
        # combine in report digest order
        ordered = sorted(results, key=lambda t: t[2].digest if t[2] else b"")
        if any(t[0] == "fail" for t in ordered):
            first = next(t for t in ordered if t[0] == "fail")
            return CheckResult("fail", "M-7/differs", [], False,
                               "verdict"), rows
        if any(t[0] == "unavailable" for t in ordered):
            first = next(t for t in ordered if t[0] == "unavailable")
            return CheckResult("unavailable", first[1], [], False,
                               "unavailable"), rows
        return CheckResult("pass", "", [], False, "verdict"), rows

    def _m7_one(self, r, a, item_id, local_verdict, after, owner,
                local_records, local_bodies):
        obj = r.obj
        if obj["authority"] != "checked":
            return ("unavailable", "M-7/report-suppressed")
        ritem = None
        for it in obj["items"]:
            if it["id"] == item_id:
                ritem = it
                break
        if ritem is None:
            return ("unavailable", "M-7/item-missing")
        rep_records = set(obj["scope"]["records"])
        rep_bodies = set(obj["scope"]["bodies"])
        common = local_records & rep_records
        common = {d for d in common
                  if (d in local_bodies) == (d in rep_bodies)}
        if a.digest.hex() not in common or \
                any(d.hex() not in common for d in a.history):
            return ("unavailable", "M-7/outside-common")
        racc = None
        for x in ritem["acceptances"]:
            if x["record"] == a.digest.hex():
                racc = x
                break
        if racc is None:
            return ("fail", "M-7/differs")
        same = (racc["local"] == local_verdict and
                racc["after"] == after and
                ritem["owner"]["key"] == owner["key"] and
                ritem["owner"]["reason"] == owner["reason"])
        if same:
            return ("pass", "")
        return ("fail", "M-7/differs")

    # patch: single-use helpers use _nodes_override when set
    def _cur_nodes(self, nodes):
        return getattr(self, "_nodes_override", None) or nodes
