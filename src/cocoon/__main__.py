"""``python -m cocoon ...`` runs the CLI, so no Scripts directory needs to be on PATH."""

from cocoon.cli import main

raise SystemExit(main())
