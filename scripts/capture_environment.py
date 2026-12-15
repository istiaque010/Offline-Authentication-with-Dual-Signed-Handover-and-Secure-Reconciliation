"""Write results/provenance/manifest_<stage>.json (environment, hashes)."""
import sys

from offline_delivery.cli import capture_environment
from offline_delivery.config import load_config

if __name__ == "__main__":
    print(capture_environment(load_config(), sys.argv[1] if len(sys.argv) > 1 else "pilot"))
