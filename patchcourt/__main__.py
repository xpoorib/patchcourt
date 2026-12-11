"""Allow ``python -m patchcourt`` as an alternative to the console script."""

from __future__ import annotations

from patchcourt.cli.app import main

if __name__ == "__main__":
    main()
