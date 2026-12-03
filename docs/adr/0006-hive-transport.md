# ADR-0006 — Hive transport: TCP frames, static site peers, no DHT

Status: Accepted · Date: 2026-12-02

## Context
The hive serves one site's LAN. Content-addressed routing over a DHT adds complexity without need at
that scale.

## Decision
One TCP connection per request; 4-byte length-prefixed frames carrying signed messages; a static peer
list per site in `config.toml`; capability adverts as soft state with a time-to-live; flooding with
de-duplication for governance objects.

## Consequences
Simple to verify and to firewall (one declared port). Cross-site relays are configuration, not
protocol.
