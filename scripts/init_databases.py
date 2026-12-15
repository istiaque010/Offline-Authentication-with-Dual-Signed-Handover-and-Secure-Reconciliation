"""Thin wrapper: python -m offline_delivery.cli init ..."""
import sys

from offline_delivery.cli import main

if __name__ == "__main__":
    main(["init"] + sys.argv[1:])
