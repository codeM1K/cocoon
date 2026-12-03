# Contributing

Thank you for helping. Issues and pull requests are welcome.

## Before you open a pull request

```sh
python -m pytest            # warnings are errors
python tools/trace.py       # every requirement stays traced to a test
uvx ruff check src tests tools
uvx --with pydantic --with cryptography --with psutil --with pytest mypy src tools
```

- Keep the requirements, the architecture and the code in step: a behaviour change updates the
  affected document in `docs/`, and a new requirement gets a test with its `req` marker.
- Diagrams are made with [Archify](https://github.com/tt-a1i/archify) only; see
  [docs/diagrams/README.md](docs/diagrams/README.md).
- A security problem goes to the maintainer privately, not into a public issue.

## Licensing of contributions

By submitting a contribution you confirm that you wrote it, or have the right to submit it, and
you license it under the licences of the part you change (AGPL-3.0-or-later for software,
CC BY-SA 4.0 for documentation). You also grant the maintainer a perpetual, worldwide,
royalty-free licence to relicense your contribution, including under commercial terms, so the
project can keep offering a commercial licence alongside the AGPL. If you cannot agree to this,
please say so in the pull request before it is merged.
