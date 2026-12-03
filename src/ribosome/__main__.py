"""``python -m ribosome ...`` runs the CLI, so no Scripts directory needs to be on PATH."""

from ribosome.cli import main

raise SystemExit(main())
