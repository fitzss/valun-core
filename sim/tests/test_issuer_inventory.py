"""Inventory must reflect the current book at the instant of each quote."""

from sim.valun_sim import CommercialNote, _issuer_inventory_by_holder


def test_inventory_tracks_fills_and_ignores_other_issuers_and_settled_notes() -> None:
    book = [
        CommercialNote(1, "A", "D1", 20, 50, 0, 5),
        CommercialNote(2, "A", "D1", 10, 10, 0, 5),
        CommercialNote(3, "A", "D2", 40, 40, 0, 5),
        CommercialNote(4, "B", "D1", 60, 60, 0, 5),
        CommercialNote(5, "A", "D1", 50, 50, 0, 5, status="REDEEMED"),
    ]
    assert _issuer_inventory_by_holder(book, "A") == {"D1": 30, "D2": 40}
    book[0].creditor_id = "D2"
    assert _issuer_inventory_by_holder(book, "A") == {"D1": 10, "D2": 60}
    assert _issuer_inventory_by_holder(book, "C") == {}
