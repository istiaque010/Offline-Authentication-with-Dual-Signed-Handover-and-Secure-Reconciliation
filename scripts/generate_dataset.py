"""Thin wrapper: python -m offline_delivery.cli generate-data ..."""
import sys

from offline_delivery.cli import main

if __name__ == "__main__":
    main(["generate-data"] + sys.argv[1:])
