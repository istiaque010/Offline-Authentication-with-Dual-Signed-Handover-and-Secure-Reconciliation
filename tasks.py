"""Cross-platform task runner (Windows has no make): python tasks.py [test|demo|pilot|main|report|all]."""
import subprocess
import sys

PY = sys.executable
CLI = [PY, "-m", "offline_delivery.cli"]
TASKS = {
    "test": [[PY, "-m", "pytest", "-q", "--junitxml=results/reports/pytest_junit.xml"]],
    "demo": [CLI + ["demo", "--scenario", "S02", "--qr-mode", "png", "--show-artifacts"]],
    "scenarios": [CLI + ["test-scenarios", "--all", "--qr-mode", "png"]],
    "pilot": [CLI + ["experiment", "--stage", "pilot"], CLI + ["report", "--stage", "pilot"], CLI + ["verify-results", "--stage", "pilot"]],
    "main": [CLI + ["experiment", "--stage", "main"], CLI + ["report", "--stage", "main"], CLI + ["verify-results", "--stage", "main"]],
}
TASKS["all"] = TASKS["test"] + TASKS["demo"] + TASKS["scenarios"] + TASKS["pilot"] + TASKS["main"]

if __name__ == "__main__":
    for cmd in TASKS[sys.argv[1] if len(sys.argv) > 1 else "all"]:
        print("+", " ".join(cmd), flush=True)
        if subprocess.run(cmd).returncode:
            sys.exit(1)
