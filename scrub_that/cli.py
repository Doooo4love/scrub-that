"""Scrub secrets and PII out of logs and text before you share them.

Pattern-based, standard library only. The detectors run in a fixed order,
most specific first, so a token inside an assignment is counted once, as
its specific type, and the generic assignment rule then leaves the
[REDACTED:...] placeholder alone.
"""

import argparse
import re
import sys
from collections import Counter

# --- 1. Private key blocks -------------------------------------------------
PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)

# --- 2. Authorization headers ----------------------------------------------
BEARER_RE = re.compile(r"\b(Bearer)\s+([A-Za-z0-9\-._~+/=]{8,})", re.IGNORECASE)
BASIC_RE = re.compile(r"\b(Basic)\s+([A-Za-z0-9+/=]{8,})", re.IGNORECASE)

# --- 3. URL credentials ------------------------------------------------------
# URLs with embedded userinfo (the password part may itself contain ':'
# but not '@' or whitespace; userinfo with no password is left alone)
URL_CREDS_RE = re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.-]*://)[^\s/@:]+:[^\s/@]+@")

# --- 4. Known token shapes ---------------------------------------------------
AWS_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
GITHUB_RE = re.compile(
    r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,255}\b"
)
SLACK_RE = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
ANTHROPIC_RE = re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")
OPENAI_RE = re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")
GOOGLE_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")

# --- 5. Generic assignments --------------------------------------------------
ASSIGNMENT_RE = re.compile(
    r"(?P<prefix>[\"']?(?P<key>[A-Za-z][A-Za-z0-9_-]*)[\"']?\s*[:=]\s*)"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s,;]+)"
)

SENSITIVE_COMPONENTS = {
    "password", "passwd", "pwd", "secret", "token", "auth",
    "apikey", "accesskey", "privatekey", "clientsecret",
}
SENSITIVE_PAIRS = {("api", "key"), ("access", "key"), ("private", "key"),
                   ("client", "secret")}

# Values that are obviously not real secrets. Redacting these just makes
# example configs and docs unreadable, so they stay.
PLACEHOLDER_VALUES = {
    "", "null", "none", "nil", "true", "false", "changeme", "change-me",
    "example", "placeholder", "redacted", "todo", "n/a", "your-api-key",
    "your_api_key", "your-token", "your_token", "your-password",
    "your_password", "your-secret", "your_secret", "insert-here",
}


def _key_is_sensitive(key):
    # Split on _ / - and camelCase humps: DB_PASSWORD -> [db, password],
    # clientSecret -> [client, secret], author -> [author] (not auth).
    parts = []
    for chunk in re.split(r"[_\-]+", key):
        parts.extend(re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+", chunk))
    parts = [p.lower().rstrip("0123456789") for p in parts if p]
    # A regex or pattern describing a secret is not itself a secret.
    if parts and parts[-1] in ("re", "regex", "pattern"):
        return False
    if any(p in SENSITIVE_COMPONENTS for p in parts):
        return True
    return any(pair in SENSITIVE_PAIRS for pair in zip(parts, parts[1:]))


def _is_placeholder(value):
    v = value.strip().strip("\"'")
    low = v.lower()
    if low in PLACEHOLDER_VALUES:
        return True
    if v.startswith(("[REDACTED", "<", "${", "{{")):
        return True
    # xxx, ***, ..., --- and friends
    if v and all(ch in "xX*.-_" for ch in v):
        return True
    if low.startswith(("your-", "your_", "<your")):
        return True
    return False


# --- 6. Credit cards (Luhn-checked) ------------------------------------------
CARD_RE = re.compile(r"(?<!\d)(?<!\d )(?<!\d-)(?:\d[ -]?){12,18}\d(?!\d)(?![ -]\d)")


def _luhn_ok(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# --- 7. Email ------------------------------------------------------------------
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b")

# --- 8. Aggressive only --------------------------------------------------------
UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PHONE_RE = re.compile(
    r"(?<!\d)(?:\+\d{1,3}[ .-]?)?(?:\(\d{3}\)[ .-]?|\d{3}[ .-])"
    r"\d{3}[ .-]\d{4}(?!\d)"
)


def scrub(text, aggressive=False, keep_email_domain=False):
    """Return (clean_text, findings) where findings maps type -> count."""
    findings = Counter()

    def sub(pattern, kind, repl, s):
        def _replace(m):
            findings[kind] += 1
            return repl(m) if callable(repl) else repl
        return pattern.sub(_replace, s)

    # 1. Private keys first: the block may contain lines that other
    #    detectors would happily chew on individually.
    text = sub(PRIVATE_KEY_RE, "private-key", "[REDACTED:private-key]", text)

    # 2. Authorization headers. Keep the scheme word, it tells the reader
    #    what kind of auth was in play.
    text = sub(BEARER_RE, "bearer-token",
               lambda m: "%s [REDACTED:bearer-token]" % m.group(1), text)
    text = sub(BASIC_RE, "basic-auth",
               lambda m: "%s [REDACTED:basic-auth]" % m.group(1), text)

    # 3. URL credentials, before email: user:pass@host is not an email.
    text = sub(URL_CREDS_RE, "url-credentials",
               lambda m: m.group(1) + "[REDACTED:url-credentials]@", text)

    # 4. Known token shapes. Anthropic before OpenAI, since sk-ant-...
    #    would otherwise match the broader sk- pattern.
    text = sub(AWS_RE, "aws-access-key", "[REDACTED:aws-access-key]", text)
    text = sub(GITHUB_RE, "github-token", "[REDACTED:github-token]", text)
    text = sub(SLACK_RE, "slack-token", "[REDACTED:slack-token]", text)
    text = sub(ANTHROPIC_RE, "anthropic-key", "[REDACTED:anthropic-key]", text)
    text = sub(OPENAI_RE, "openai-key", "[REDACTED:openai-key]", text)
    text = sub(GOOGLE_RE, "google-api-key", "[REDACTED:google-api-key]", text)
    text = sub(JWT_RE, "jwt", "[REDACTED:jwt]", text)

    # 5. Generic assignments: sensitive-looking key, redact the value only.
    def _assignment(m):
        if not _key_is_sensitive(m.group("key")):
            return m.group(0)
        raw = m.group("value")
        if _is_placeholder(raw):
            return m.group(0)
        # Peel trailing punctuation off a bare value, e.g. one in parens
        suffix = ""
        if raw[:1] not in ("\"", "'"):
            stripped = raw.rstrip(")]}>")
            suffix = raw[len(stripped):]
            raw = stripped
            if _is_placeholder(raw):
                return m.group(0)
        findings["secret"] += 1
        if raw[:1] in ("\"", "'") and raw[-1:] == raw[:1] and len(raw) >= 2:
            return "%s%s[REDACTED:secret]%s" % (m.group("prefix"), raw[0], raw[0])
        return m.group("prefix") + "[REDACTED:secret]" + suffix

    text = ASSIGNMENT_RE.sub(_assignment, text)

    # 6. Credit cards, but only when Luhn says the number could be real.
    #    Order numbers and timestamps that fail Luhn stay readable.
    def _card(m):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and _luhn_ok(digits):
            findings["credit-card"] += 1
            return "[REDACTED:credit-card]"
        return m.group(0)

    text = CARD_RE.sub(_card, text)

    # 7. Email.
    if keep_email_domain:
        text = sub(EMAIL_RE, "email",
                   lambda m: "[REDACTED:email]@" + m.group(1), text)
    else:
        text = sub(EMAIL_RE, "email", "[REDACTED:email]", text)

    # 8. Aggressive: things that are often the useful part of a log, so
    #    they are opt-in.
    if aggressive:
        text = sub(UUID_RE, "uuid", "[REDACTED:uuid]", text)

        def _ipv4(m):
            if all(int(octet) <= 255 for octet in m.group(0).split(".")):
                findings["ip-address"] += 1
                return "[REDACTED:ip-address]"
            return m.group(0)

        text = IPV4_RE.sub(_ipv4, text)
        text = sub(PHONE_RE, "phone-number", "[REDACTED:phone-number]", text)

    return text, dict(findings)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="scrub-that",
        description="Scrub secrets and PII out of logs/text before sharing them.",
    )
    parser.add_argument("files", nargs="*",
                        help="files to scrub (default: stdin; '-' means stdin)")
    parser.add_argument("--check", action="store_true",
                        help="print counts by type instead of scrubbed text; "
                             "exit 1 if anything is found, 0 if clean")
    parser.add_argument("--aggressive", action="store_true",
                        help="also scrub IPv4 addresses, phone numbers and UUIDs")
    parser.add_argument("--keep-email-domain", action="store_true",
                        help="keep the domain part of email addresses")
    args = parser.parse_args(argv)

    chunks = []
    if not args.files:
        chunks.append(sys.stdin.read())
    else:
        for path in args.files:
            if path == "-":
                chunks.append(sys.stdin.read())
                continue
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    chunks.append(fh.read())
            except OSError as exc:
                print("scrub-that: %s" % exc, file=sys.stderr)
                return 2

    total = Counter()
    cleaned = []
    for chunk in chunks:
        clean, found = scrub(chunk, aggressive=args.aggressive,
                             keep_email_domain=args.keep_email_domain)
        cleaned.append(clean)
        total.update(found)

    if args.check:
        for kind in sorted(total):
            print("%s: %d" % (kind, total[kind]))
        if not total:
            print("no matches found", file=sys.stderr)
            return 0
        return 1

    try:
        sys.stdout.write("".join(cleaned))
    except BrokenPipeError:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
