"""Thin wrapper: python -m offline_delivery.cli verify-results ..."""
import sys

from offline_delivery.cli import main

if __name__ == "__main__":
    main(["verify-results"] + sys.argv[1:])
