"""Allow `python -m bsc_nym_auditor`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
