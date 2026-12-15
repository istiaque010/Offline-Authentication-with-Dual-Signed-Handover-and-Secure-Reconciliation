"""Thin wrapper: python -m offline_delivery.cli test-scenarios ..."""
import sys

from offline_delivery.cli import main

if __name__ == "__main__":
    main(["test-scenarios"] + sys.argv[1:])
