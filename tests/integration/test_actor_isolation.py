"""Actors as separate OS processes; an audit hook denies access to server state."""
import os

import pytest


@pytest.fixture
def iso_world(make_world):
    return make_world("PROPOSED", mode="png", hosting="subprocess")


def test_actors_are_separate_processes_and_protocol_works(iso_world, fam):
    r = iso_world.run_case(fam("S02")[0])
    assert r["decision"] == "AUTHORIZED" and r["fulfillments"] == 1
    pids = {iso_world._bobs[k].getpid() for k in iso_world._bobs} | {iso_world._alices[k].getpid() for k in iso_world._alices}
    assert os.getpid() not in pids and len(pids) == 2


def test_offline_actor_cannot_open_server_files(iso_world, fam):
    c = fam("S02")[0]
    iso_world.run_case(c)
    bob = iso_world._bobs[c["courier_id"]]
    alice = iso_world._alices[c["customer_id"]]
    assert bob.try_sqlite(str(iso_world.server.db_path)).startswith("DENIED")
    assert alice.try_read(str(iso_world.root / "server" / "server_ed25519.key")).startswith("DENIED")
    assert bob.try_read(str(iso_world.root / "bob" / c["courier_id"] / "bob.db")) == "READ_OK"
