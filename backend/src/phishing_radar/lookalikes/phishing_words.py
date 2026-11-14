import re
from dataclasses import dataclass
from typing import Final

SHORT_WORD_MAX_LENGTH: Final = 3

# fmt: off
PHISHING_WORDS: Final[frozenset[str]] = frozenset(
    {
        "access", "account", "accounts", "activate", "activation", "auth", "authenticate", "authentication",
        "authorize", "identity", "login", "logon", "member", "members", "passcode", "password", "profile",
        "reactivate", "register", "registration", "session", "signin", "signon", "user", "validate",
        "validation", "verification", "verified", "verify",
        "alert", "alerts", "blocked", "confirm", "confirmation", "fraud", "locked", "notice", "notification",
        "protect", "protection", "recover", "recovery", "reset", "restore", "secure", "security", "suspend",
        "suspended", "unblock", "unlock", "update", "updates", "upgrade",
        "bank", "banking", "benefit", "benefits", "billing", "bonus", "card", "cards", "cashback", "cerb",
        "claim", "claims", "credit", "crypto", "debit", "deposit", "deposits", "invest", "investing",
        "invoice", "loan", "loans", "mortgage", "payment", "payments", "rebate", "rebates", "receive",
        "refund", "refunds", "revenue", "reward", "rewards", "statement", "statements", "taxes", "trading",
        "transfer", "transfers", "wallet",
        "apps", "assist", "assistance", "canada", "client", "clients", "customer", "customers", "help",
        "helpdesk", "info", "message", "mobile", "official", "online", "portal", "service", "services",
        "support",
        "acces", "aide", "alerte", "alertes", "authentification", "banque", "carte", "cartes", "compte",
        "comptes", "confirmer", "connecter", "connexion", "deblocage", "debloquer", "depot", "enligne",
        "identifiant", "identification", "impot", "impots", "miseajour", "paiement", "paiements", "portail",
        "prestation", "prestations", "recompense", "recompenses", "remboursement", "rembourser", "remise",
        "securise", "securite", "verifier", "virement", "virements",
        "2fa", "app", "ca", "com", "gst", "hst", "id", "mfa", "mon", "my", "net", "org", "otp", "pay", "qc",
        "sms", "tax", "web",
    }
)
# fmt: on

_SHORT_WORDS: Final = frozenset(word for word in PHISHING_WORDS if len(word) <= SHORT_WORD_MAX_LENGTH)
_LONG_WORDS_LONGEST_FIRST: Final = sorted(
    (word for word in PHISHING_WORDS if len(word) > SHORT_WORD_MAX_LENGTH),
    key=lambda word: (-len(word), word),
)
_LONG_WORD_PATTERN: Final = re.compile("|".join(_LONG_WORDS_LONGEST_FIRST))
_LONG_WORD_AT_EVERY_POSITION: Final = re.compile(f"(?=({'|'.join(_LONG_WORDS_LONGEST_FIRST)}))")
_TOKEN_PATTERN: Final = re.compile(r"[^-]+")
_LONGEST_WORD_LENGTH: Final = max(len(word) for word in PHISHING_WORDS)
_DIGITS: Final = frozenset("0123456789")
_LURE_FILLERS: Final = frozenset("-0123456789")
_NOT_REACHED: Final = 0
_REACHED_BY_DIGITS: Final = 1
_REACHED_WITH_A_SHORT_WORD: Final = 2
_REACHED_WITH_A_LONG_WORD: Final = 3


@dataclass(frozen=True, slots=True, kw_only=True)
class PhishingWordOccurrence:
    """One phishing word found in a text, and where: ``text[start:end] == word``."""

    word: str
    start: int
    end: int


def has_phishing_word(text: str) -> bool:
    """Whether lowercase ``text`` holds a phishing word: a long one anywhere, a short one as a whole token."""
    if _LONG_WORD_PATTERN.search(text) is not None:
        return True
    return not _SHORT_WORDS.isdisjoint(text.split("-"))


def find_phishing_words(text: str) -> list[PhishingWordOccurrence]:
    """Every phishing word in lowercase ``text``, by position; long words inside other words count too."""
    occurrences = [
        PhishingWordOccurrence(
            word=match.group(1), start=match.start(), end=match.start() + len(match.group(1))
        )
        for match in _LONG_WORD_AT_EVERY_POSITION.finditer(text)
    ]
    occurrences.extend(
        PhishingWordOccurrence(word=match.group(), start=match.start(), end=match.end())
        for match in _TOKEN_PATTERN.finditer(text)
        if match.group() in _SHORT_WORDS
    )
    return sorted(occurrences, key=lambda occurrence: (occurrence.start, -len(occurrence.word)))


def is_lure_token(token: str, *, requires_long_word: bool = False) -> bool:
    """Whether lowercase ``token`` is made only of phishing words and digits, with at least one word."""
    reach = [_NOT_REACHED] * (len(token) + 1)
    reach[0] = _REACHED_BY_DIGITS
    for start, character in enumerate(token):
        if reach[start] == _NOT_REACHED:
            continue
        if character in _DIGITS:
            reach[start + 1] = max(reach[start + 1], reach[start])
        for end in range(start + 1, min(len(token), start + _LONGEST_WORD_LENGTH) + 1):
            if token[start:end] in PHISHING_WORDS:
                word_reach = (
                    _REACHED_WITH_A_LONG_WORD
                    if end - start > SHORT_WORD_MAX_LENGTH
                    else _REACHED_WITH_A_SHORT_WORD
                )
                reach[end] = max(reach[end], reach[start], word_reach)
    needed = _REACHED_WITH_A_LONG_WORD if requires_long_word else _REACHED_WITH_A_SHORT_WORD
    return reach[len(token)] >= needed


def find_lure_prefix_ends(text: str) -> list[int]:
    """Where a run of phishing words, digits and hyphens at the start of lowercase ``text`` can end."""
    is_reached = [False] * (len(text) + 1)
    is_reached[0] = True
    for start in range(len(text)):
        if not is_reached[start]:
            continue
        if text[start] in _LURE_FILLERS:
            is_reached[start + 1] = True
        for end in range(start + 1, min(len(text), start + _LONGEST_WORD_LENGTH) + 1):
            if _is_lure_word_at(text, start, end):
                is_reached[end] = True
    return [end for end, reached in enumerate(is_reached) if reached]


def find_lure_suffix_starts(text: str) -> list[int]:
    """Where a run of phishing words, digits and hyphens at the end of lowercase ``text`` can start."""
    is_reached = [False] * (len(text) + 1)
    is_reached[len(text)] = True
    for end in range(len(text), 0, -1):
        if not is_reached[end]:
            continue
        if text[end - 1] in _LURE_FILLERS:
            is_reached[end - 1] = True
        for start in range(max(0, end - _LONGEST_WORD_LENGTH), end):
            if _is_lure_word_at(text, start, end):
                is_reached[start] = True
    return [start for start in range(len(text), -1, -1) if is_reached[start]]


def _is_lure_word_at(text: str, start: int, end: int) -> bool:
    if text[start:end] not in PHISHING_WORDS:
        return False
    if end - start > SHORT_WORD_MAX_LENGTH:
        return True
    return (start == 0 or text[start - 1] == "-") and (end == len(text) or text[end] == "-")
