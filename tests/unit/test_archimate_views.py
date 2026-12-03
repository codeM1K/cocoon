"""Diagrams in the ArchiMate export (REP-1): without them a tool imports nothing it can show."""

from __future__ import annotations

from itertools import pairwise
from xml.etree import ElementTree as ET

import pytest

from ribosome.governance.diagram import Edge, View, ViewConnection, ViewNode, layered, ranks
from ribosome.governance.repository import ARCHIMATE_NS, XSI_NS, ArchModel
from tests.conftest import sample_arch_model

NS = {"a": ARCHIMATE_NS}
XSI_TYPE = f"{{{XSI_NS}}}type"


def _walk(nodes: list[ViewNode]) -> list[tuple[ViewNode, ViewNode | None]]:
    out: list[tuple[ViewNode, ViewNode | None]] = []
    stack: list[tuple[ViewNode, ViewNode | None]] = [(n, None) for n in nodes]
    while stack:
        n, parent = stack.pop()
        out.append((n, parent))
        stack.extend((c, n) for c in n.children)
    return out


def _overlap(a: ViewNode, b: ViewNode) -> bool:
    return a.x < b.x + b.w and b.x < a.x + a.w and a.y < b.y + b.h and b.y < a.y + a.h


@pytest.fixture
def model() -> ArchModel:
    return sample_arch_model()


@pytest.mark.req("REP-1")
def test_overview_and_one_view_per_host(model: ArchModel) -> None:
    names = [v.name for v in model.views()]
    assert names == ["Baseline overview", "Host app1", "Host db1", "Host ws1"]


@pytest.mark.req("REP-1")
def test_every_element_and_relationship_is_shown(model: ArchModel) -> None:
    views = model.views()
    shown_elements = {n.element for v in views for n, _ in _walk(v.nodes)}
    assert shown_elements == set(model.elements)
    drawn = {c.relationship for v in views for c in v.connections}
    nested = {(parent.element, n.element)
              for v in views for n, parent in _walk(v.nodes) if parent is not None}
    for r in model.relationships:
        assert r.id in drawn or (r.type == "Composition" and (r.source, r.target) in nested), r


@pytest.mark.req("REP-1")
def test_view_geometry(model: ArchModel) -> None:
    def check(v: View) -> None:
        for n, parent in _walk(v.nodes):
            assert n.w > 0 and n.h > 0 and n.x >= 0 and n.y >= 0
            if parent is not None:  # absolute coordinates: a child lies inside its parent
                assert parent.x <= n.x and n.x + n.w <= parent.x + parent.w
                assert parent.y <= n.y and n.y + n.h <= parent.y + parent.h
        for siblings in [v.nodes] + [n.children for n, _ in _walk(v.nodes)]:
            for i, a in enumerate(siblings):
                assert not any(_overlap(a, b) for b in siblings[i + 1:]), (v.name, a)

    for v in model.views():
        check(v)


@pytest.mark.req("REP-1")
def test_connections_match_their_relationships(model: ArchModel) -> None:
    rels = {r.id: r for r in model.relationships}
    for v in model.views():
        placed = {n.id: n.element for n, _ in _walk(v.nodes)}
        for c in v.connections:
            r = rels[c.relationship]
            assert (placed[c.source], placed[c.target]) == (r.source, r.target)


@pytest.mark.req("REP-1", "QR-04")
def test_views_in_exchange_xml(model: ArchModel) -> None:
    xml = model.to_xml()
    assert xml == model.to_xml()  # deterministic
    root = ET.fromstring(xml)
    assert [c.tag.split("}")[1] for c in root][-1] == "views"  # schema order: views last
    ids = [e.get("identifier") for e in root.iter() if e.get("identifier")]
    assert len(ids) == len(set(ids))  # xs:ID values are unique across the document
    assert all(i is not None and i[0].isalpha() for i in ids)
    elements = {e.get("identifier") for e in root.findall("a:elements/a:element", NS)}
    rels = {r.get("identifier") for r in root.findall("a:relationships/a:relationship", NS)}
    views = root.findall("a:views/a:diagrams/a:view", NS)
    assert len(views) == 4 and all(v.get(XSI_TYPE) == "Diagram" for v in views)
    for v in views:
        assert v.find("a:name", NS) is not None
        nodes = {n.get("identifier"): n for n in v.iter(f"{{{ARCHIMATE_NS}}}node")}
        assert all(n.get(XSI_TYPE) == "Element" and n.get("elementRef") in elements
                   for n in nodes.values())
        for c in v.findall("a:connection", NS):
            assert c.get(XSI_TYPE) == "Relationship" and c.get("relationshipRef") in rels
            assert c.get("source") in nodes and c.get("target") in nodes


@pytest.mark.req("REP-1")
def test_host_view_groups_parts_by_type(model: ArchModel) -> None:
    db_view = next(v for v in model.views() if v.name == "Host db1")
    container = db_view.nodes[0]
    assert model.elements[container.element].name == "db1"
    rows: dict[str, set[int]] = {}
    for child in container.children:
        rows.setdefault(model.elements[child.element].type, set()).add(child.y)
    assert max(rows["SystemSoftware"]) < min(rows["TechnologyInterface"])
    peers = {model.elements[n.element].name for n in db_view.nodes[1:]}
    assert peers == {"app1"}  # db1 serves app1; ws1 is not its neighbour


def busy_model() -> ArchModel:
    """Long Serving chains, an edge that skips layers, a two-host cycle, an isolated host."""
    m = sample_arch_model()
    h = {n: m.add("Node", n, f"node|{n}") for n in ("h0", "h1", "h2", "h3", "h4", "h5", "h6")}
    for src, dst in (("h1", "h0"), ("h2", "h1"), ("h3", "h2"), ("h3", "h0"), ("h4", "h5"),
                     ("h5", "h4"), ("h2", "h0")):
        m.relate("Serving", h[src], h[dst], "tcp/443")
    m.relate("Serving", h["h1"], h["h0"], "tcp/80")  # a second flow between the same pair
    for svc in ("git", "wiki"):
        m.relate("Serving", m.add("ApplicationService", svc, f"appsvc|{svc}"),
                 m.add("BusinessRole", "Tester", "role|Tester"))
    return m


def _anchor(n: ViewNode, p: tuple[int, int]) -> tuple[int, int]:
    """Where a tool with orthogonal anchors attaches a connection whose nearest bendpoint is p.
    The bendpoint must lie outside the box, facing one of its sides, and not on its border
    (a bendpoint on the border leaves the arrowhead without a direction)."""
    x, y = p
    if n.x < x < n.x + n.w:
        assert y < n.y or y > n.y + n.h, (n, p)
        return (x, n.y if y < n.y else n.y + n.h)
    assert n.y < y < n.y + n.h, (n, p)  # facing a vertical side
    assert x < n.x or x > n.x + n.w, (n, p)
    return (n.x if x < n.x else n.x + n.w, y)


def _polyline(v: View, c: ViewConnection) -> list[tuple[int, int]]:
    boxes = {n.id: n for n in v.nodes}  # top level only: nested boxes sit inside a host
    pts = c.bendpoints
    assert pts, c
    return [_anchor(boxes[c.source], pts[0]), *pts, _anchor(boxes[c.target], pts[-1])]


def _crosses(n: ViewNode, a: tuple[int, int], b: tuple[int, int]) -> bool:
    """Whether the orthogonal segment a-b passes through the interior of box n."""
    (x1, y1), (x2, y2) = a, b
    if x1 == x2:
        return n.x < x1 < n.x + n.w and min(y1, y2) < n.y + n.h and max(y1, y2) > n.y
    return n.y < y1 < n.y + n.h and min(x1, x2) < n.x + n.w and max(x1, x2) > n.x


def _check_routes(v: View) -> None:
    for c in v.connections:
        pts = _polyline(v, c)
        for a, b in pairwise(pts):
            assert a[0] == b[0] or a[1] == b[1], (v.name, c)  # orthogonal
            hit = [n for n in v.nodes if _crosses(n, a, b)]
            assert not hit, (v.name, c, a, b, hit)


def _overlaps(a: tuple[tuple[int, int], tuple[int, int]],
              b: tuple[tuple[int, int], tuple[int, int]]) -> bool:
    """Whether two orthogonal segments share a stretch of positive length."""
    (ax1, ay1), (ax2, ay2) = a
    (bx1, by1), (bx2, by2) = b
    if ax1 == ax2 == bx1 == bx2:
        return min(max(ay1, ay2), max(by1, by2)) > max(min(ay1, ay2), min(by1, by2))
    if ay1 == ay2 == by1 == by2:
        return min(max(ax1, ax2), max(bx1, bx2)) > max(min(ax1, ax2), min(bx1, bx2))
    return False


@pytest.mark.req("REP-1")
@pytest.mark.parametrize("make", [sample_arch_model, busy_model])
def test_connections_are_orthogonal_and_cross_no_box(make: object) -> None:
    model = make()  # type: ignore[operator]
    for v in model.views():
        _check_routes(v)


@pytest.mark.req("REP-1")
def test_connections_do_not_run_on_top_of_each_other() -> None:
    v = busy_model().views()[0]
    segs = [(c.id, s) for c in v.connections
            for s in pairwise(_polyline(v, c))]
    for i, (ca, a) in enumerate(segs):
        clash = [(cb, b) for cb, b in segs[i + 1:] if cb != ca and _overlaps(a, b)]
        assert not clash, (ca, a, clash)


@pytest.mark.req("REP-1")
def test_overview_bands_and_serving_direction() -> None:
    m = busy_model()
    v = m.views()[0]
    y = {n.element: n.y for n in v.nodes}
    by_name = {m.elements[e].name: yy for e, yy in y.items()}
    # business above application above technology
    assert max(by_name[r] for r in ("Developer", "Tester")) < min(by_name[s] for s in
                                                                  ("jira", "git", "wiki"))
    assert by_name["jira"] < min(by_name[h] for h in ("db1", "h0", "h6"))
    # a server is drawn below the hosts it serves, except where a cycle has to be broken
    for src, dst in (("h1", "h0"), ("h2", "h1"), ("h3", "h2"), ("h3", "h0"),
                     ("db1", "app1"), ("app1", "ws1")):
        assert by_name[src] > by_name[dst], (src, dst)
    assert by_name["h4"] != by_name["h5"]
    _check_routes(v)


@pytest.mark.req("REP-1")
def test_ranks_break_cycles() -> None:
    edges = [Edge("r1", "a", "b"), Edge("r2", "b", "c"), Edge("r3", "c", "a")]
    layer = ranks({"a": 0, "b": 0, "c": 0}, edges)
    assert sorted(layer.values()) == [0, 1, 2]
    nodes, conns = layered("v", layer, {"a": "a", "b": "b", "c": "c"}, edges)
    _check_routes(View("v", "cycle", "", nodes, conns))
    assert all(isinstance(c, ViewConnection) and c.bendpoints for c in conns)


@pytest.mark.req("REP-1")
def test_empty_model_has_no_views() -> None:
    assert ArchModel("empty").views() == []
