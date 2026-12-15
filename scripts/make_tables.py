"""Thin wrapper: python -m offline_delivery.cli report ..."""
import sys

from offline_delivery.cli import main

if __name__ == "__main__":
    main(["report"] + sys.argv[1:])
