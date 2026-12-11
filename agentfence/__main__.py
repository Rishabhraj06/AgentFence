"""Module entrypoint for `python -m agentfence`."""

import sys

from agentfence.cli import main

if __name__ == "__main__":
    sys.exit(main())
