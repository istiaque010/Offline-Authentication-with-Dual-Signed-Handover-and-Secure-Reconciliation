"""Thin wrapper: python -m offline_delivery.cli demo ..."""
import sys

from offline_delivery.cli import main

if __name__ == "__main__":
    main(["demo"] + sys.argv[1:])
