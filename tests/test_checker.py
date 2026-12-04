"""The real email checker (offline red-flag analysis of a pasted email)."""

from __future__ import annotations

from phishsense.services import checker


def titles(report) -> set[str]:
    return {f.title for f in report.findings}


def test_examples():
    bad = checker.check(**checker.EXAMPLES["Suspicious: parcel fee"])
    assert bad.verdict == checker.LIKELY_PHISHING
    assert {"Organisation name, personal mail address", "Read the address from the right",
            "Asks for something sensitive"} <= titles(bad)
    good = checker.check(**checker.EXAMPLES["Genuine: team update"])
    assert good.verdict == checker.NO_SIGNS and not good.findings
    assert checker.NO_SIGNS_CAVEAT in good.advice      # never says "safe"


def test_parse_sender():
    assert checker.parse_sender('"IT Desk" <it@Example.com>') == ("IT Desk", "it@example.com")
    assert checker.parse_sender("ann@example.org") == ("", "ann@example.org")
    assert checker.parse_sender("just a name") == ("just a name", None)


def test_registrable_handles_country_suffixes():
    assert checker.registrable("mail.example.co.uk") == "example.co.uk"
    assert checker.registrable("a.b.example.com") == "example.com"


def test_link_tricks():
    report = checker.check(body="Go to http://192.168.10.4/login or https://bit.ly/x1 or "
                                "https://www.paypal.com@evil.example/ and www.xn--pple-43d.com")
    assert {"Link to a bare IP address", "Shortened link", "'@' trick in a link",
            "Disguised characters in a link"} <= titles(report)
    assert all(u.startswith("http") for u in report.links)


def test_sender_tricks():
    report = checker.check(sender='"ceo@corvane.com" <boss.office@gmail.com>')
    assert "Display name hides another address" in titles(report)
    report = checker.check(sender="Support <help@paypa1-secure.com>")
    assert {"Digits replacing letters", "Domain built from security words"} <= titles(report)
    report = checker.check(sender="Corvane IT <it@corvane-support.com>")
    assert "Look-alike domain" in titles(report)


def test_attachments_from_field_and_body():
    report = checker.check(attachments="invoice.pdf.exe; notes.txt",
                           body="See the attached Holiday_2027.xlsm")
    details = " ".join(f.detail for f in report.findings)
    assert "double extension" in details and "macro" in details
    assert report.verdict == checker.LIKELY_PHISHING


def test_empty_input_has_no_findings():
    report = checker.check()
    assert report.verdict == checker.NO_SIGNS and report.score == 0
