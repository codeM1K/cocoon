"""Architecture repository: facts, usage aggregates, baseline, ArchiMate export, gaps, Seeds.

Requirements: HIV-1, SEE-8, SEE-9, REP-1..REP-5.
"""

from __future__ import annotations

import hmac
import json
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from xml.etree import ElementTree as ET

from ribosome.clock import DAY, Clock, system_clock
from ribosome.crypto import sha256_hex
from ribosome.errors import PolicyError, VerificationError
from ribosome.governance.diagram import Edge, View, ViewNode, layered, nested, ranks, view_id
from ribosome.governance.store import GovStore
from ribosome.schemas.facts import ENDPOINT_FACT_KINDS, CatalogEntry, Fact, UsageContribution
from ribosome.schemas.governance import Certificate, Genome, Mission, What, WhyItem

ARCHIMATE_NS = "http://www.opengroup.org/xsd/archimate/3.0/"
XSI_NS = "http://www.w3.org/2001/XMLSchema-instance"

ELEMENT_LAYERS: dict[str, str] = {
    **{t: "business" for t in (
        "BusinessActor", "BusinessRole", "BusinessCollaboration", "BusinessInterface",
        "BusinessProcess", "BusinessFunction", "BusinessInteraction", "BusinessEvent",
        "BusinessService", "BusinessObject", "Contract", "Representation", "Product")},
    **{t: "application" for t in (
        "ApplicationComponent", "ApplicationCollaboration", "ApplicationInterface",
        "ApplicationFunction", "ApplicationInteraction", "ApplicationProcess",
        "ApplicationEvent", "ApplicationService", "DataObject")},
    **{t: "technology" for t in (
        "Node", "Device", "SystemSoftware", "TechnologyCollaboration", "TechnologyInterface",
        "Path", "CommunicationNetwork", "TechnologyFunction", "TechnologyProcess",
        "TechnologyInteraction", "TechnologyEvent", "TechnologyService", "Artifact",
        "Equipment", "Facility", "DistributionNetwork", "Material")},
    **{t: "motivation" for t in (
        "Stakeholder", "Driver", "Assessment", "Goal", "Outcome", "Principle", "Requirement",
        "Constraint", "Meaning", "Value")},
    **{t: "strategy" for t in ("Resource", "Capability", "ValueStream", "CourseOfAction")},
    **{t: "implementation" for t in (
        "WorkPackage", "Deliverable", "ImplementationEvent", "Plateau", "Gap")},
    **{t: "other" for t in ("Grouping", "Location", "AndJunction", "OrJunction")},
}
RELATIONSHIP_TYPES: frozenset[str] = frozenset({
    "Composition", "Aggregation", "Assignment", "Realization", "Serving", "Access",
    "Influence", "Triggering", "Flow", "Specialization", "Association",
})
GAP_LAYERS = frozenset({"technology", "application"})
STALE_AFTER_S = 3 * DAY
# bands of the overview diagram, top to bottom
BANDS = ("strategy", "motivation", "business", "application", "technology", "implementation",
         "other")


@dataclass
class Element:
    id: str
    type: str
    name: str
    props: dict[str, str] = field(default_factory=dict)

    @property
    def layer(self) -> str:
        return ELEMENT_LAYERS[self.type]


@dataclass
class Relationship:
    id: str
    type: str
    source: str
    target: str
    name: str = ""


@dataclass
class ArchModel:
    name: str
    elements: dict[str, Element] = field(default_factory=dict)
    relationships: list[Relationship] = field(default_factory=list)

    def add(self, type_: str, name: str, key: str, **props: str) -> Element:
        if type_ not in ELEMENT_LAYERS:
            raise ValueError(f"not an ArchiMate element type: {type_}")
        eid = "id-" + sha256_hex(f"{type_}|{key}".encode())[:24]
        el = self.elements.get(eid)
        if el is None:
            el = Element(eid, type_, name, dict(props))
            self.elements[eid] = el
        return el

    def relate(self, type_: str, source: Element, target: Element, name: str = "") -> None:
        if type_ not in RELATIONSHIP_TYPES:
            raise ValueError(f"not an ArchiMate relationship type: {type_}")
        rid = "id-" + sha256_hex(f"{type_}|{source.id}|{target.id}|{name}".encode())[:24]
        if any(r.id == rid for r in self.relationships):
            return
        self.relationships.append(Relationship(rid, type_, source.id, target.id, name))

    # views (REP-1) ----------------------------------------------------------------------

    def views(self) -> list[View]:
        """Diagrams for the export: an overview, and one view per host with the parts it is
        composed of nested inside it (nesting shows composition). Without views an ArchiMate
        tool imports the model but has nothing to open."""
        hosts = sorted((e for e in self.elements.values() if e.type == "Node"),
                       key=lambda e: (e.name, e.id))
        host_ids = {h.id for h in hosts}
        parts = {r.target for r in self.relationships
                 if r.type == "Composition" and r.source in host_ids}
        views = [self._overview([e for e in self.elements.values() if e.id not in parts])]
        views += [self._host_view(h) for h in hosts]
        return [v for v in views if v.nodes]

    def _overview(self, shown: list[Element]) -> View:
        vid = view_id("overview")
        ids = {e.id for e in shown}
        edges = [Edge(r.id, r.source, r.target) for r in self.relationships
                 if r.source in ids and r.target in ids]
        layer = ranks({e.id: BANDS.index(e.layer) for e in shown}, edges)
        nodes, conns = layered(vid, layer, {e.id: e.name for e in shown}, edges)
        return View(vid, "Baseline overview",
                    "Hosts, roles and services discovered by Ribosome, business above application "
                    "above technology; a host is drawn below the hosts it serves. Open a Host "
                    "view for what runs on each host.", nodes, conns)

    def _host_view(self, host: Element) -> View:
        vid = view_id(f"host|{host.id}")
        composed = [r for r in self.relationships
                    if r.type == "Composition" and r.source == host.id]
        parts = sorted({r.target: self.elements[r.target] for r in composed}.values(),
                       key=lambda e: (e.type, e.name, e.id))
        nested_ids = {r.id for r in composed}
        edges = [Edge(r.id, r.source, r.target) for r in self.relationships
                 if r.id not in nested_ids and r.source != r.target
                 and host.id in (r.source, r.target)
                 and self.elements[r.target if r.source == host.id else r.source].type == "Node"]
        peers = sorted({e.target if e.source == host.id else e.source for e in edges},
                       key=lambda p: (self.elements[p].name, p))
        nodes, conns = nested(vid, host.id, [(e.id, e.type) for e in parts], peers, edges)
        return View(vid, f"Host {host.name}",
                    f"What Ribosome discovered on {host.name}. Elements drawn inside the host are "
                    "composed into it; the hosts beside it serve it or are served by it.",
                    nodes, conns)

    def to_xml(self) -> str:
        """REP-1: ArchiMate Open Exchange Format, with diagrams."""
        ET.register_namespace("", ARCHIMATE_NS)
        ET.register_namespace("xsi", XSI_NS)
        def q(tag: str) -> str:
            return f"{{{ARCHIMATE_NS}}}{tag}"
        xsi_type = f"{{{XSI_NS}}}type"
        lang = {"xml:lang": "en"}

        root = ET.Element(q("model"), {"identifier": "id-baseline-model"})
        ET.SubElement(root, q("name"), {"xml:lang": "en"}).text = self.name
        els = ET.SubElement(root, q("elements"))
        for el in sorted(self.elements.values(), key=lambda e: (e.type, e.name, e.id)):
            node = ET.SubElement(els, q("element"),
                                 {"identifier": el.id, f"{{{XSI_NS}}}type": el.type})
            ET.SubElement(node, q("name"), {"xml:lang": "en"}).text = el.name
        if self.relationships:
            rels = ET.SubElement(root, q("relationships"))
            for r in self.relationships:
                attrs = {"identifier": r.id, "source": r.source, "target": r.target,
                         f"{{{XSI_NS}}}type": r.type}
                node = ET.SubElement(rels, q("relationship"), attrs)
                if r.name:
                    ET.SubElement(node, q("name"), {"xml:lang": "en"}).text = r.name
        views = self.views()
        if views:
            diagrams = ET.SubElement(ET.SubElement(root, q("views")), q("diagrams"))

            def emit(parent: ET.Element, n: ViewNode) -> None:
                node = ET.SubElement(parent, q("node"), {
                    "identifier": n.id, "elementRef": n.element, xsi_type: "Element",
                    "x": str(n.x), "y": str(n.y), "w": str(n.w), "h": str(n.h)})
                for child in n.children:
                    emit(node, child)

            for v in views:
                view = ET.SubElement(diagrams, q("view"),
                                     {"identifier": v.id, xsi_type: "Diagram"})
                ET.SubElement(view, q("name"), lang).text = v.name
                ET.SubElement(view, q("documentation"), lang).text = v.documentation
                for n in v.nodes:
                    emit(view, n)
                for c in v.connections:
                    conn = ET.SubElement(view, q("connection"), {
                        "identifier": c.id, "relationshipRef": c.relationship,
                        xsi_type: "Relationship", "source": c.source, "target": c.target})
                    for bx, by in c.bendpoints:
                        ET.SubElement(conn, q("bendpoint"), {"x": str(bx), "y": str(by)})
        ET.indent(root)
        return ET.tostring(root, encoding="unicode", xml_declaration=True)


@dataclass
class GapReport:
    included: list[dict[str, str]]
    new: list[dict[str, str]]
    potentially_eliminated: list[dict[str, str]]
    work_packages: list[dict[str, str]]


def _norm(name: str) -> str:
    return " ".join(name.lower().split())


class Repository:
    def __init__(self, store: GovStore, genome: Callable[[], Genome | None],
                 clock: Clock = system_clock) -> None:
        self.store = store
        self.genome = genome
        self.clock = clock

    # facts (HIV-1, SEE-9) ---------------------------------------------------------------

    def publish_fact(self, fact: Fact, writer: Certificate) -> None:
        if fact.writer != writer.ribosome_id:
            raise VerificationError("fact writer does not match the signing certificate")
        if fact.subject_host != writer.host_id:
            raise VerificationError("a ribosome may only write facts about its own host (HIV-1)")
        if writer.host_kind == "endpoint" and fact.kind not in ENDPOINT_FACT_KINDS:
            raise PolicyError(f"endpoints may not publish {fact.kind} facts (SEE-9)")
        if fact.observed_at > self.clock() + 300:
            raise VerificationError("fact observed in the future")
        with self.store.tx() as db:
            db.execute(
                "INSERT OR REPLACE INTO facts (subject_host, fact_key, kind, writer, observed_at, "
                "data) VALUES (?, ?, ?, ?, ?, ?)",
                (fact.subject_host, fact.key(), fact.kind, fact.writer, fact.observed_at,
                 json.dumps(fact.data, sort_keys=True)))

    def _facts(self) -> list[tuple[str, str, dict[str, Any]]]:
        since = self.clock() - STALE_AFTER_S
        rows = self.store.query(
            "SELECT subject_host, kind, data FROM facts WHERE observed_at >= ? "
            "ORDER BY subject_host, kind, fact_key", (since,))
        return [(str(h), str(k), json.loads(d)) for h, k, d in rows]

    # usage (SEE-8) --------------------------------------------------------------------

    def _usage_secret(self) -> bytes:
        secret = self.store.get_json("usage_secret")
        if secret is None:
            secret = os.urandom(32).hex()
            self.store.set_json("usage_secret", secret)
        return bytes.fromhex(str(secret))

    def contribute_usage(self, writer: Certificate, items: list[UsageContribution]) -> int:
        """Store contributions without the contributor's identity (SEE-8).

        The distinct-contributor token is derived here, from the authenticated ribosome and the
        period, under a secret only the plane holds. A ribosome therefore counts once per period
        however many contributions it sends, and stored rows cannot be linked to it without
        the secret (RIB-SEC-007 RR-3)."""
        stored = 0
        secret = self._usage_secret()
        for c in items:
            if c.role != writer.role:
                raise VerificationError("usage contribution names a role the writer does not hold")
            token = hmac.new(secret, f"{writer.ribosome_id}|{c.period}".encode(),
                             "sha256").hexdigest()
            with self.store.tx() as db:
                cur = db.execute(
                    "INSERT OR IGNORE INTO usage (role, service, period, token) "
                    "VALUES (?, ?, ?, ?)",
                    (c.role, c.service, c.period, token))
                stored += cur.rowcount
        return stored

    def released_usage(self) -> list[tuple[str, str, str, int]]:
        g = self.genome()
        k = g.privacy.k_min if g else 10**9
        rows = self.store.query(
            "SELECT role, service, period, COUNT(DISTINCT token) FROM usage "
            "GROUP BY role, service, period HAVING COUNT(DISTINCT token) >= ?", (k,))
        return [(str(r), str(s), str(p), int(n)) for r, s, p, n in rows]

    # baseline (REP-1, REP-5) ------------------------------------------------------------

    def baseline(self) -> ArchModel:
        model = ArchModel("Discovered baseline")
        facts = self._facts()
        nodes: dict[str, Element] = {}
        addresses: dict[str, str] = {}
        listens: dict[tuple[str, int], str] = {}
        for host, kind, d in facts:
            if kind == "node":
                nodes[host] = model.add("Node", host, f"node|{host}", hostname=d["hostname"])
                for a in d.get("addresses", []):
                    addresses[a] = host
        for host, kind, d in facts:
            node = nodes.get(host) or model.add("Node", host, f"node|{host}")
            nodes[host] = node
            if kind == "service":
                sw = model.add("SystemSoftware", d["name"], f"sw|{host}|{d['name']}")
                model.relate("Composition", node, sw)
            elif kind == "listen":
                ti = model.add("TechnologyInterface", f"{d['process']} {d['proto']}/{d['port']}",
                               f"ti|{host}|{d['proto']}|{d['port']}")
                model.relate("Composition", node, ti)
                listens[(host, int(d["port"]))] = d["process"]
        for host, kind, d in facts:
            if kind != "flow":
                continue
            server = addresses.get(d["remote_addr"])
            if server is None or server == host or (server, int(d["remote_port"])) not in listens:
                continue
            model.relate("Serving", nodes[server], nodes[host],
                         f"{d['proto']}/{d['remote_port']}")
        for role, service, _period, _n in self.released_usage():
            br = model.add("BusinessRole", role, f"role|{role}")
            svc = model.add("ApplicationService", service, f"appsvc|{service}")
            model.relate("Serving", svc, br)
        return model

    def catalog(self) -> list[CatalogEntry]:
        facts = self._facts()
        addr: dict[str, list[str]] = {}
        for host, kind, d in facts:
            if kind == "node":
                addr[host] = list(d.get("addresses", []))
        out: list[CatalogEntry] = []
        for host, kind, d in facts:
            if kind == "listen":
                for a in addr.get(host, []):
                    out.append(CatalogEntry(host_id=host, address=a, port=int(d["port"]),
                                            service=str(d["process"])))
        return out

    # target and gaps (REP-2, REP-3) ---------------------------------------------------

    def set_target(self, target: dict[str, Any]) -> None:
        elements = target.get("elements", [])
        ids = set()
        for e in elements:
            if e.get("type") not in ELEMENT_LAYERS:
                raise PolicyError(f"invalid element type in target: {e.get('type')}")
            if not isinstance(e.get("id"), str) or not isinstance(e.get("name"), str):
                raise PolicyError("target elements need string id and name")
            ids.add(e["id"])
        for r in target.get("relationships", []):
            if r.get("type") not in RELATIONSHIP_TYPES:
                raise PolicyError(f"invalid relationship type in target: {r.get('type')}")
            if r.get("source") not in ids or r.get("target") not in ids:
                raise PolicyError("target relationship refers to an unknown element")
        for role in target.get("roles", []):
            for w in role.get("why", []):
                for ref in (w.get("goal"), w.get("outcome")):
                    if ref not in ids:
                        raise PolicyError(f"role {role.get('name')} refers to unknown {ref}")
        self.store.set_json("target", target)

    def target(self) -> dict[str, Any]:
        return self.store.get_json("target") or {"elements": [], "relationships": [], "roles": []}

    def gaps(self) -> GapReport:
        base = self.baseline()
        tgt = self.target()
        b = {(e.type, _norm(e.name)): e for e in base.elements.values() if e.layer in GAP_LAYERS}
        t = {(e["type"], _norm(e["name"])): e for e in tgt["elements"]
             if ELEMENT_LAYERS.get(e["type"]) in GAP_LAYERS}
        inc = [{"type": k[0], "name": t[k]["name"]} for k in sorted(b.keys() & t.keys())]
        new = [{"type": k[0], "name": t[k]["name"]} for k in sorted(t.keys() - b.keys())]
        gone = [{"type": k[0], "name": b[k].name} for k in sorted(b.keys() - t.keys())]
        wps = [{"work_package": f"Implement {x['type']} {x['name']}", "element": x["name"],
                "action": "implement"} for x in new]
        wps += [{"work_package": f"Retire or add to target: {x['type']} {x['name']}",
                 "element": x["name"], "action": "review"} for x in gone]
        return GapReport(inc, new, gone, wps)

    # seeds (REP-4) --------------------------------------------------------------------

    def seed_parts(self, host_id: str, role: str) -> tuple[What, list[WhyItem], list[Mission]]:
        base = self.baseline()
        node_id = "id-" + sha256_hex(f"Node|node|{host_id}".encode())[:24]
        realized = sorted(
            base.elements[r.target].name for r in base.relationships
            if r.source == node_id and r.type == "Composition"
            and base.elements[r.target].type == "SystemSoftware")
        what = What(host_element=f"Node:{host_id}", realizes=realized)
        tgt = self.target()
        by_id = {e["id"]: e for e in tgt["elements"]}
        why: list[WhyItem] = []
        for r in tgt.get("roles", []):
            if _norm(r.get("name", "")) != _norm(role):
                continue
            for w in r.get("why", []):
                goal, outcome = by_id[w["goal"]], by_id[w["outcome"]]
                if ELEMENT_LAYERS[goal["type"]] != "motivation" or \
                        ELEMENT_LAYERS[outcome["type"]] != "motivation":
                    raise PolicyError("Why must reference motivation elements (REP-3)")
                why.append(WhyItem(goal=goal["name"], outcome=outcome["name"],
                                   indicator=w["indicator"]))
        names = {_norm(n) for n in realized} | {_norm(host_id)}
        missions = [Mission(work_package=wp["work_package"][:512], description=wp["action"])
                    for wp in self.gaps().work_packages if _norm(wp["element"]) in names]
        return what, why, missions
