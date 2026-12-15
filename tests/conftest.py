import shutil
import uuid
from pathlib import Path

import pytest

from offline_delivery.actors.runner import World
from offline_delivery.config import ROOT, load_config
from offline_delivery.data.scenario_generator import generate_families
from offline_delivery.transport.offline_channel import QrSettings


@pytest.fixture(scope="session")
def cfg():
    return load_config()


@pytest.fixture
def tmp_root():
    p = ROOT / "runtime" / "pytest" / uuid.uuid4().hex[:10]
    yield p
    shutil.rmtree(p, ignore_errors=True)


@pytest.fixture
def make_world(cfg, tmp_root):
    worlds = []

    def _make(system="PROPOSED", mode="bypass", **kw):
        w = World(tmp_root / f"{system}_{len(worlds)}", system, cfg, QrSettings.from_cfg(cfg["qr"], mode), **kw)
        worlds.append(w)
        return w

    yield _make
    for w in worlds:
        w.close()


@pytest.fixture
def fam(cfg):
    def _f(name, n=1, seed=5):
        return generate_families(cfg, seed, n, [name])
    return _f
