"""Diagram layout for the ArchiMate export (REP-1).

Two layouts are provided. ``layered`` draws an overview: elements in horizontal layers, with
connections routed orthogonally through the channels between layers and through gaps reserved
where they pass a layer, so that no connection crosses a box. ``nested`` draws one host with its
parts inside it and its neighbours beside it.

Coordinates are absolute, as the Open Exchange Format requires, also for nested nodes and
bendpoints. Sizes are in pixels.
"""

from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field
from itertools import pairwise

from ribosome.crypto import sha256_hex

BOX_W, BOX_H = 160, 55
MARGIN = 40
NEST_GAP, NEST_PAD, NEST_HEAD = 10, 15, 30
NEST_MAX_COLS = 8
ITEM_GAP = 40      # horizontal gap between boxes in a layer
ROW_GAP = 80       # minimum height of the channel between two layers
LANE = 12          # spacing of parallel connections in a channel
PASS_W = 20        # width reserved where a connection passes through a layer
PEER_GAP = 160     # distance between a host and its neighbours in a host view
SWEEPS = 4         # barycentre ordering passes


@dataclass
class ViewNode:
    id: str
    element: str
    x: int
    y: int
    w: int
    h: int
    children: list[ViewNode] = field(default_factory=list)


@dataclass
class ViewConnection:
    id: str
    relationship: str
    source: str  # ViewNode id
    target: str  # ViewNode id
    bendpoints: list[tuple[int, int]] = field(default_factory=list)


@dataclass
class View:
    id: str
    name: str
    documentation: str
    nodes: list[ViewNode]
    connections: list[ViewConnection]


@dataclass(frozen=True)
class Edge:
    relationship: str
    source: str  # element id
    target: str  # element id


def view_id(key: str) -> str:
    return "id-" + sha256_hex(f"view|{key}".encode())[:24]


def ranks(groups: dict[str, int], edges: list[Edge]) -> dict[str, int]:
    """Layer of each element, 0 at the top.

    ``groups`` maps each element to its band (business above application above technology).
    Within a band an element is drawn below the elements it points at, so that Serving
    connections point upwards as ArchiMate convention has it. Cycles are broken by ignoring
    the edge that closes them."""
    out: dict[str, list[str]] = defaultdict(list)
    for e in edges:
        if e.source != e.target and groups[e.source] == groups[e.target]:
            out[e.source].append(e.target)
    height: dict[str, int] = {}
    on_stack: set[str] = set()

    def visit(v: str) -> int:
        if v in height:
            return height[v]
        on_stack.add(v)
        h = 0
        for t in sorted(out[v]):
            if t not in on_stack:
                h = max(h, visit(t) + 1)
        on_stack.discard(v)
        height[v] = h
        return h

    for v in sorted(groups):
        visit(v)
    depth = {g: 0 for g in groups.values()}
    for v, g in groups.items():
        depth[g] = max(depth[g], height[v] + 1)
    offset, acc = {}, 0
    for g in sorted(depth):
        offset[g] = acc
        acc += depth[g]
    return {v: offset[groups[v]] + height[v] for v in groups}


def layered(vid: str, layer: dict[str, int], label: dict[str, str],
            edges: list[Edge]) -> tuple[list[ViewNode], list[ViewConnection]]:
    """Sugiyama-style layout of the elements in ``layer`` (element id -> layer)."""
    if not layer:
        return [], []
    level: dict[str, int] = dict(layer)
    rows: dict[int, list[str]] = defaultdict(list)
    for el in sorted(layer, key=lambda e: (label[e], e)):
        rows[layer[el]].append(el)
    chains: list[tuple[Edge, list[str]]] = []
    for e in edges:
        la, lb = layer[e.source], layer[e.target]
        if la == lb:
            continue  # same layer: not produced by ranks(); drawn without routing below
        step = 1 if lb > la else -1
        passes = []
        for r in range(la + step, lb, step):
            key = f"{e.relationship}@{r}"
            rows[r].append(key)
            level[key] = r
            passes.append(key)
        chains.append((e, [e.source, *passes, e.target]))
    above: dict[str, list[str]] = defaultdict(list)
    below: dict[str, list[str]] = defaultdict(list)
    for _, chain in chains:
        for a, b in pairwise(chain):
            top, bottom = (a, b) if level[a] < level[b] else (b, a)
            below[top].append(bottom)
            above[bottom].append(top)
    n_rows = max(level.values()) + 1
    order = [rows.get(r, []) for r in range(n_rows)]

    def reorder(r: int, ref: int, nbrs: dict[str, list[str]]) -> None:
        pos = {k: i for i, k in enumerate(order[ref])}
        def key(item: tuple[int, str]) -> tuple[float, int]:
            i, k = item
            ns = [pos[n] for n in nbrs[k] if n in pos]
            return (sum(ns) / len(ns) if ns else float(i), i)
        order[r] = [k for _, k in sorted(enumerate(order[r]), key=key)]

    for _ in range(SWEEPS):
        for r in range(1, n_rows):
            reorder(r, r - 1, above)
        for r in range(n_rows - 2, -1, -1):
            reorder(r, r + 1, below)

    def width(k: str) -> int:
        return BOX_W if k in layer else PASS_W

    row_w = [sum(width(k) for k in row) + ITEM_GAP * max(0, len(row) - 1) for row in order]
    max_w = max(row_w)
    x: dict[str, int] = {}
    for r, row in enumerate(order):
        cur = MARGIN + (max_w - row_w[r]) // 2
        for k in row:
            x[k] = cur
            cur += width(k) + ITEM_GAP

    def centre(k: str) -> int:
        return x[k] + width(k) // 2

    # A segment is one hop of one connection: (relationship, hop index, upper end, lower end
    # or the other way round). Everything below is keyed by segment, so that two connections
    # between the same pair of elements get their own ports and lanes.
    Seg = tuple[str, int, str, str]
    segments: dict[int, list[Seg]] = defaultdict(list)  # channel c: between layers c, c + 1
    for e, chain in chains:
        for i, (a, b) in enumerate(pairwise(chain)):
            segments[min(level[a], level[b])].append((e.relationship, i, a, b))
    channel_h = [max(ROW_GAP, (len(segments[c]) + 1) * LANE) for c in range(n_rows)]
    y = [MARGIN]
    for r in range(1, n_rows):
        y.append(y[-1] + BOX_H + channel_h[r - 1])

    # ports: connections leave a box spread along the side that faces them
    ports: dict[tuple[Seg, str], int] = {}
    sides: dict[tuple[str, str], list[tuple[Seg, str]]] = defaultdict(list)
    for segs in segments.values():
        for s in segs:
            _, _, a, b = s
            for this, other in ((a, b), (b, a)):
                if this in layer:
                    side = "top" if level[other] < level[this] else "bottom"
                    sides[(this, side)].append((s, other))
    for (k, _side), ends in sides.items():
        ends.sort(key=lambda so: (centre(so[1]), so[0]))
        for i, (s, _other) in enumerate(ends):
            ports[(s, k)] = x[k] + (i + 1) * BOX_W // (len(ends) + 1)

    def end_x(s: Seg, k: str) -> int:
        return ports[(s, k)] if k in layer else centre(k)

    lanes: dict[Seg, int] = {}
    for c, segs in segments.items():
        segs.sort(key=lambda s: (min(end_x(s, s[2]), end_x(s, s[3])), s))
        for i, s in enumerate(segs):
            lanes[s] = y[c] + BOX_H + (i + 1) * channel_h[c] // (len(segs) + 1)

    nodes = {el: ViewNode(view_id(f"{vid}|{el}"), el, x[el], y[layer[el]], BOX_W, BOX_H)
             for el in layer}
    conns: list[ViewConnection] = []
    for e, chain in chains:
        # No bendpoint on a box border: the tool anchors the connection by projecting the
        # nearest bendpoint onto the box, which lands on the port because the port's x lies
        # inside the box. A bendpoint on the border would leave a zero-length last segment
        # and an arrowhead without a direction.
        pts: list[tuple[int, int]] = []
        for i, (a, b) in enumerate(pairwise(chain)):
            s = (e.relationship, i, a, b)
            pts += [(end_x(s, a), lanes[s]), (end_x(s, b), lanes[s])]
        dedup = [p for i, p in enumerate(pts) if i == 0 or p != pts[i - 1]]
        conns.append(ViewConnection(view_id(f"{vid}|{e.relationship}"), e.relationship,
                                    nodes[e.source].id, nodes[e.target].id, dedup))
    for e in edges:
        if layer[e.source] == layer[e.target]:
            conns.append(ViewConnection(view_id(f"{vid}|{e.relationship}"), e.relationship,
                                        nodes[e.source].id, nodes[e.target].id))
    return sorted(nodes.values(), key=lambda n: (n.y, n.x)), conns


def nested(vid: str, host: str, parts: list[tuple[str, str]], peers: list[str],
           edges: list[Edge]) -> tuple[list[ViewNode], list[ViewConnection]]:
    """One host with ``parts`` ((element id, kind), in drawing order) inside it, each kind
    starting a new row, and ``peers`` beside it joined by ``edges``."""
    cols = max(1, min(NEST_MAX_COLS, math.ceil(math.sqrt(len(parts)))))
    children: list[ViewNode] = []
    row, col, last = 0, 0, None
    for el, kind in parts:
        if col == cols or (last is not None and kind != last):
            row, col = row + 1, 0
        last = kind
        children.append(ViewNode(view_id(f"{vid}|{el}"), el,
                                 MARGIN + NEST_PAD + col * (BOX_W + NEST_GAP),
                                 MARGIN + NEST_HEAD + row * (BOX_H + NEST_GAP), BOX_W, BOX_H))
        col += 1
    if parts:
        w = 2 * NEST_PAD + cols * BOX_W + (cols - 1) * NEST_GAP
        h = NEST_HEAD + (row + 1) * (BOX_H + NEST_GAP) - NEST_GAP + NEST_PAD
    else:
        w, h = BOX_W, BOX_H
    container = ViewNode(view_id(f"{vid}|{host}"), host, MARGIN, MARGIN, w, h, children)
    nodes = [container]
    peer_nodes: dict[str, ViewNode] = {}
    for i, p in enumerate(peers):
        vn = ViewNode(view_id(f"{vid}|{p}"), p, MARGIN + w + PEER_GAP,
                      MARGIN + i * (BOX_H + ITEM_GAP), BOX_W, BOX_H)
        peer_nodes[p] = vn
        nodes.append(vn)
    by_peer: dict[str, list[Edge]] = defaultdict(list)
    for e in edges:
        by_peer[e.target if e.source == host else e.source].append(e)
    conns: list[ViewConnection] = []
    for p, es in by_peer.items():
        pn = peer_nodes[p]
        for i, e in enumerate(es):
            py = pn.y + BOX_H // 2 + round((i - (len(es) - 1) / 2) * LANE)
            hy = min(max(py, MARGIN + NEST_HEAD // 2), MARGIN + h - NEST_PAD)
            mid = MARGIN + w + PEER_GAP // 2
            # bendpoints beside both boxes, so that the anchors project onto facing sides
            pts = [(mid, hy)] if hy == py else [(mid, hy), (mid, py)]
            if e.source != host:
                pts.reverse()
            src, dst = (container, pn) if e.source == host else (pn, container)
            conns.append(ViewConnection(view_id(f"{vid}|{e.relationship}"), e.relationship,
                                        src.id, dst.id, pts))
    return nodes, conns
