"""Thin wrapper: python -m offline_delivery.cli experiment ..."""
import sys

from offline_delivery.cli import main

if __name__ == "__main__":
    main(["experiment"] + sys.argv[1:])
