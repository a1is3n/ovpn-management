"""nftables identifier naming — must be collision-safe and id-prefixed so two
groups with names that slugify the same don't share a set/chain."""
from backend.app.services import nft_manager as n


import re


def test_safe_group_name():
    assert n.safe_group_name("Dev Ops!") == "dev_ops"
    assert n.safe_group_name("!!!") == "group"  # empty after strip → fallback
    # Non-ASCII (Turkish) must still yield a valid nft identifier: only
    # [a-z0-9_], no leading/trailing underscore, non-empty.
    out = n.safe_group_name("İK / Muhasebe")
    assert out and re.fullmatch(r"[a-z0-9_]+", out)
    assert not out.startswith("_") and not out.endswith("_")


def test_group_set_and_chain_names():
    assert n.group_set_name("IT", 2) == "group_g2_it"
    assert n.group_chain_name("IT", 2) == "chain_group_g2_it"


def test_id_prefix_prevents_collision():
    # "Dev Ops" and "Dev-Ops" slugify identically but differ by id
    assert n.group_set_name("Dev Ops", 1) != n.group_set_name("Dev-Ops", 2)
    assert n.group_set_name("Dev Ops", 1) == "group_g1_dev_ops"
    assert n.group_set_name("Dev-Ops", 2) == "group_g2_dev_ops"
