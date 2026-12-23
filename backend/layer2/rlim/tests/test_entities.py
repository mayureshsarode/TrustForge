import re

import pytest

from layer2.rlim.entities import EntityValidationError, extract_entities, protect_entities


@pytest.mark.parametrize(
    ("kind", "message", "value"),
    [
        ("url", "See (https://बँक.example/a(b)?ref=%2F&n=१२#टॅब).", "https://बँक.example/a(b)?ref=%2F&n=१२#टॅब"),
        ("url", "Visit bank.example.in/pay/१२?ref=ABCDE", "bank.example.in/pay/१२?ref=ABCDE"),
        ("url", "Open https://example.in/a(b)?value=;!", "https://example.in/a(b)?value=;!"),
        ("url", "Open www.example.in.", "www.example.in"),
        ("phone", "फोन +९१\u00a0९८७६५‑४३२१० करा", "+९१\u00a0९८७६५‑४३२१०"),
        ("phone", "Call 1800-200-5533", "1800-200-5533"),
        ("phone", "फोन ९८७६५४३२१० करा", "९८७६५४३२१०"),
        ("phone", "Call +４４２０７９４６０９５８", "+４４２０７９４６０９５８"),
        ("upi_id", "Pay to Asha.१२+rent@okaxis.", "Asha.१२+rent@okaxis"),
        ("email", "Contact Asha+rent@example.in.", "Asha+rent@example.in"),
        ("amount", "भुगतान ₹\u202f१,२३,४५६.७८ करो", "₹\u202f१,२३,४५६.७८"),
        ("amount", "देय रक्कम  ५० हजार रुपये आहे", "५० हजार रुपये"),
        ("amount", "Charge INR ١٢٬٣٤٥٫٦٧ today", "INR ١٢٬٣٤٥٫٦٧"),
        ("amount", "Fee Rs.500/- today", "Rs.500/-"),
        ("identifier", "IFSC ABCD0१२३४५६", "ABCD0१२३४५६"),
        ("identifier", "खाते क्रमांक: १२३४५६७८९०१२", "१२३४५६७८९०१२"),
    ],
)
def test_extract_and_restore_exact_values(kind, message, value):
    protected = protect_entities(message)
    entity, = protected.entities
    assert (entity.kind, entity.value) == (kind, value)
    assert message[entity.start:entity.end] == value
    assert value not in protected.text
    assert protected.restore(protected.text) == message


def test_repeated_entities_are_independent_and_may_reorder():
    text = "😀 ₹५० ते ₹५०, मग Asha@okaxis"
    protected = protect_entities(text)
    assert [(e.value, e.start, e.end) for e in protected.entities] == [
        ("₹५०", 2, 5), ("₹५०", 9, 12), ("Asha@okaxis", 17, 28),
    ]
    first, second, payee = re.findall(r"\[\[RLIM_[0-9]+_[0-9]+\]\]", protected.text)
    assert len({first, second, payee}) == 3
    assert protected.restore(f"Do not pay {payee} between {second} and {first}.") == (
        "Do not pay Asha@okaxis between ₹५० and ₹५०."
    )


def test_overlaps_keep_the_semantically_complete_entity():
    text = (
        "upi://pay?pa=1234567890@okaxis&am=500 "
        "bank.example.in/pay?pa=foo@okaxis&amount=₹500 "
        "1234567890@example.in team.com+ops@example.in ₹1234567890 1234567890@okaxis "
        "account no: १२३४५६७८९०"
    )
    assert [(entity.kind, entity.value) for entity in extract_entities(text)] == [
        ("url", "upi://pay?pa=1234567890@okaxis&am=500"),
        ("url", "bank.example.in/pay?pa=foo@okaxis&amount=₹500"),
        ("email", "1234567890@example.in"),
        ("email", "team.com+ops@example.in"),
        ("amount", "₹1234567890"),
        ("upi_id", "1234567890@okaxis"),
        ("identifier", "१२३४५६७८९०"),
    ]


@pytest.mark.parametrize(
    "transformed",
    [
        "[[RLIM_0_0]]",
        "[[RLIM_0_0]] [[RLIM_0_0]]",
        "[[RLIM_0_0]] [[RLIM_0_1]] [[RLIM_0_1]]",
        "[[RLIM_0_0]] [[RLIM_0_2]]",
        "[[RLIM_0_0]] [[RLIM_0_१]]",
        "[[RLIM_0_0]] [[rlim_0_1]]",
        "[[RLIM_0_0]] [[RLIM_0_1]",
        "[[RLIM_0_0]] [[RLIM_0_1]] [[RLIM_0_broken]]",
    ],
)
def test_invalid_placeholders_fail_closed(transformed):
    protected = protect_entities("₹५० and ₹५०")
    with pytest.raises(EntityValidationError, match="placeholders"):
        protected.restore(transformed)


def test_restoration_rejects_extra_literal_entities():
    protected = protect_entities("Pay ₹५०")
    with pytest.raises(EntityValidationError, match="occurrence counts"):
        protected.restore(protected.text + " and ₹५०")


def test_original_placeholder_like_text_survives():
    original = "Keep [[rlim_0_0]] and ₹५०"
    protected = protect_entities(original)
    assert "[[RLIM_1_0]]" in protected.text
    assert protected.restore(protected.text) == original


def test_no_entities_passes_through():
    protected = protect_entities("पैसे पाठवू नका")
    assert protected.entities == ()
    assert protected.restore("Do not send money") == "Do not send money"
