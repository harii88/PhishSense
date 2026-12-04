"""Emails the mail gateway quarantines (the Spam folder).

These are the crude, mass-mailed attacks that real filters stop before they
reach anyone: their domains are on the gateway's threat feed, and most carry
technical signs a filter can check by itself. They are shown in the Spam
folder so trainees see what the filter does, with the reason it was caught.
They are never scored and their links cannot be clicked.

Same conventions as emails.py (``{link}`` placeholder, fictional domains only).
``indicators`` explain to the trainee why the email is phishing.
"""

from __future__ import annotations

SPAM_EMAILS: list[dict] = [
    dict(
        code="spam-prize-claim",
        sender_name="International Prize Desk",
        sender_address="claims@intl-prize-desk.win",
        subject="CONGRATULATIONS!!! You have WON EUR 850,000",
        body=(
            "<p>Dear Winner,</p>"
            "<p>Your email address was selected in our international draw. To claim your "
            "prize IMMEDIATELY send your full name, bank details and a copy of your ID "
            "using the form below.</p>"
            "<p>{link}</p>"
            "<p>Claims not made within 48 hours are cancelled.</p>"
        ),
        link_text="Claim my prize",
        link_url="http://intl-prize-desk.win/claim",
        indicators=[
            "You cannot win a draw you never entered.",
            "Asks for bank details and an ID copy.",
            "Capital letters, exclamation marks and a 48-hour limit.",
        ],
    ),
    dict(
        code="spam-crypto-double",
        sender_name="QuickCoin Profits",
        sender_address="invest@quickcoin-profits.biz",
        subject="Double your money in 24 hours - guaranteed",
        body=(
            "<p>Hello friend,</p>"
            "<p>Our trading robot doubles every deposit in 24 hours. Thousands of people "
            "already earn from home. Act now - only 20 places left today!</p>"
            "<p>{link}</p>"
        ),
        link_text="Start earning now",
        link_url="http://quickcoin-profits.biz/register",
        indicators=[
            "Guaranteed returns do not exist.",
            "Unknown sender with a generic greeting.",
            "'Only 20 places left today' pushes you to act without thinking.",
        ],
    ),
    dict(
        code="spam-customs-fee",
        sender_name="Parcel Customs Service",
        sender_address="customs@parcel-customs-fee.top",
        subject="Your parcel is held at customs - pay EUR 2.99",
        body=(
            "<p>Dear Customer,</p>"
            "<p>Your parcel cannot be delivered until a customs fee of EUR 2.99 is paid. "
            "Pay immediately to avoid return of the parcel.</p>"
            "<p>{link}</p>"
        ),
        link_text="Pay customs fee",
        link_url="http://parcel-customs-fee.top/pay",
        indicators=[
            "A tiny fee is used to collect your card details.",
            "No tracking number, shop or courier name.",
            "The payment page is on an unknown domain over plain http://.",
        ],
    ),
    dict(
        code="spam-account-suspended",
        sender_name="Account Security Center",
        sender_address="security@account-verify-alert.info",
        subject="URGENT: your account has been SUSPENDED",
        body=(
            "<p>ATTENTION USER,</p>"
            "<p>We detected suspicious login attempts. Your account is suspended until you "
            "verify your account and password.</p>"
            "<p>{link}</p>"
        ),
        link_text="Verify account",
        link_url="http://account-verify-alert.info/login",
        indicators=[
            "It does not even say which account or which company.",
            "Asks for your password on an unknown site.",
            "Capital letters and a threat of suspension.",
        ],
    ),
    dict(
        code="spam-receipt-exe",
        sender_name="Secure Docs Transfer",
        sender_address="billing@secure-docs-transfer.cc",
        subject="Payment receipt #551920",
        body=(
            "<p>Hello,</p>"
            "<p>Please find attached your payment receipt. Open the file to view the "
            "details.</p>"
        ),
        attachment_name="Payment_Receipt_551920.pdf.exe",
        indicators=[
            "The file ends in .exe - it is a program pretending to be a PDF.",
            "You made no payment to this company.",
        ],
    ),
    dict(
        code="spam-tax-refund",
        sender_name="Tax Refund Department",
        sender_address="refunds@tax-refund-portal.xyz",
        subject="You are eligible for a tax refund of EUR 418.50",
        body=(
            "<p>Dear Taxpayer,</p>"
            "<p>After the annual calculation you are eligible to receive a refund. Submit "
            "your card details within 24 hours to receive the payment.</p>"
            "<p>{link}</p>"
        ),
        link_text="Get my refund",
        link_url="http://tax-refund-portal.xyz/refund",
        indicators=[
            "Tax offices do not ask for card details by email.",
            "Generic greeting and a 24-hour limit.",
            "Unknown .xyz domain over plain http://.",
        ],
    ),
]
