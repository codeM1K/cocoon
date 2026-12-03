# Diagrams

Every diagram in this repository is made with **[Archify](https://github.com/tt-a1i/archify)**,
and only with Archify: no Mermaid, no hand-drawn SVG. Each diagram is kept as its source
(`<name>.json`), its interactive viewer (`<name>.html`, published on [GitHub Pages](https://codem1k.github.io/ribosome/docs/diagrams/how-it-works.html)) and static light and
dark images (`<name>-light.svg`, `<name>-dark.svg`) that the Markdown documents embed.

| Diagram | Archify type | Used in | Evidence |
| --- | --- | --- | --- |
| [how-it-works](https://codem1k.github.io/ribosome/docs/diagrams/how-it-works.html) | architecture | [README](../../README.md#-how-it-works) | 19 source ranges |
| [lifecycle](https://codem1k.github.io/ribosome/docs/diagrams/lifecycle.html) | lifecycle | [README](../../README.md#lifecycle), [AD-005 §5.7](../04-architecture-description.md) | 13 source ranges |
| [deployment](https://codem1k.github.io/ribosome/docs/diagrams/deployment.html) | architecture | [README](../../README.md#-run-it-for-real), [AD-005 §5.3](../04-architecture-description.md) | 9 source ranges |
| [context](https://codem1k.github.io/ribosome/docs/diagrams/context.html) | architecture | [AD-005 §4](../04-architecture-description.md) | 4 source ranges |
| [functional](https://codem1k.github.io/ribosome/docs/diagrams/functional.html) | architecture | [AD-005 §5.1](../04-architecture-description.md) | 20 source ranges |
| [docs-map](https://codem1k.github.io/ribosome/docs/diagrams/docs-map.html) | tree | [Documentation map](../README.md) | every document |
| [pilot-topology](https://codem1k.github.io/ribosome/docs/diagrams/pilot-topology.html) | architecture | [RIB-TR-016](../15-multi-host-pilot.md) | deployment record |
| [concept-loop](https://codem1k.github.io/ribosome/docs/diagrams/concept-loop.html) | workflow | [Concept baseline §3](../00-concept-baseline.md) | conceptual |
| [concept-architecture](https://codem1k.github.io/ribosome/docs/diagrams/concept-architecture.html) | architecture | [Concept baseline §4](../00-concept-baseline.md) | conceptual |
| [concept-ribosome](https://codem1k.github.io/ribosome/docs/diagrams/concept-ribosome.html) | architecture | [Concept baseline §5](../00-concept-baseline.md) | conceptual |
| [concept-trust](https://codem1k.github.io/ribosome/docs/diagrams/concept-trust.html) | lifecycle | [Concept baseline §7](../00-concept-baseline.md) | conceptual |

Diagrams with evidence pin a commit in `meta.repository`; each component links to the source
lines that support it, and Archify verifies those lines against that commit.

## Regenerating a diagram

With the Archify skill installed (`~/.claude/skills/archify`), from the repository root:

```sh
A=~/.claude/skills/archify/bin
node $A/archify.mjs finalize <type> docs/diagrams/<name>.json docs/diagrams/<name>.html \
  --repo-root . --quality showcase --out-dir docs/diagrams/.receipts/<name>
rm -f docs/diagrams/<name>-light.svg docs/diagrams/<name>-dark.svg
node $A/export-svg.mjs docs/diagrams/<name>.html docs/diagrams/<name>-light.svg light
node $A/export-svg.mjs docs/diagrams/<name>.html docs/diagrams/<name>-dark.svg dark
```

Omit `--repo-root .` for the conceptual diagrams. When the cited code changes, move
`meta.repository.revision` to the new commit and update the line ranges; `finalize` refuses a
reference that no longer holds. Its receipts are verification evidence and are not committed.

## Licences of the generated files

The interactive viewers embed Archify's runtime, which is licensed under the Apache License 2.0;
each `.html` file carries Archify's licence and notices. The `.svg` images embed the JetBrains Mono
typeface under the SIL Open Font License 1.1, whose text each image carries. These terms apply to
those embedded components whatever licence covers the rest of the repository.
