# scrub-that

You need help with a crash, so you paste the log into a GitHub issue. Or a
support ticket. Or an AI chat. Somewhere in the middle of that log is a
database password, an API key, and a customer's email address, and now
they're all in someone else's system.

scrub-that is a small filter for that moment. Pipe text in, get the same
text back with secrets and PII swapped for `[REDACTED:type]` placeholders.
The structure of the log survives, so it stays useful for debugging; the
parts that would ruin your week don't. Standard-library Python, no
dependencies.

```bash
git clone https://github.com/Doooo4love/scrub-that
cd scrub-that
pip install .
scrub-that app.log > clean.log
```

Or skip the install and pipe through it:

```bash
kubectl logs deploy/api | python3 -m scrub_that
```

Here's the idea, using the fake log in `examples/` (every value in it is
made up). Before:

```
2026-01-15T09:12:03Z INFO  connecting to postgres://appuser:fake-db-password@db.example.com:5432/appdb
2026-01-15T09:12:04Z DEBUG github token ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE accepted
2026-01-15T09:12:07Z DEBUG Authorization: Bearer fake-bearer-token-1234567890
2026-01-15T09:12:09Z WARN  login failed for jane.doe@example.com, password=hunter2-is-not-real
2026-01-15T09:12:10Z INFO  config echo: token=${API_TOKEN} password=changeme (placeholders, not secrets)
2026-01-15T09:12:11Z INFO  payment ok, card 4242 4242 4242 4242, order 1234 5678 9012 3456
```

After `scrub-that examples/dirty.log`:

```
2026-01-15T09:12:03Z INFO  connecting to postgres://[REDACTED:url-credentials]@db.example.com:5432/appdb
2026-01-15T09:12:04Z DEBUG github token [REDACTED:github-token] accepted
2026-01-15T09:12:07Z DEBUG Authorization: Bearer [REDACTED:bearer-token]
2026-01-15T09:12:09Z WARN  login failed for [REDACTED:email], password=[REDACTED:secret]
2026-01-15T09:12:10Z INFO  config echo: token=${API_TOKEN} password=changeme (placeholders, not secrets)
2026-01-15T09:12:11Z INFO  payment ok, card [REDACTED:credit-card], order 1234 5678 9012 3456
```

Note the last two lines: obvious placeholders like `changeme` and
`${API_TOKEN}` are left alone, and so is the order number, because it
fails the credit-card checksum. The goal is a log you can still read.

## What it catches

- **Private key blocks** — `BEGIN ... PRIVATE KEY` through the matching
  `END` line, replaced as one unit.
- **Authorization headers** — `Bearer ...` and `Basic ...`, keeping the
  scheme word so the reader knows what kind of auth it was.
- **URL credentials** — `postgres://`, `redis://`, `https://`, anything
  with `user:pass@host`. Host and path stay.
- **Known token shapes** — AWS access keys, GitHub tokens (classic and
  fine-grained), Slack tokens, OpenAI and Anthropic keys, Google API
  keys, and JWTs.
- **Generic assignments** — a sensitive-looking key (`password`,
  `api_key`, `client_secret`, `DB_PASSWORD`, `accessToken`, ...) followed
  by `=` or `:`; the value is redacted, the key stays. Quoted, unquoted,
  JSON, env-file style. Placeholder values are skipped, and lookalike
  keys like `author` or `tokenize` don't trigger it.
- **Credit cards** — 13–19 digit sequences that pass the Luhn checksum.
  Numbers that fail Luhn are treated as what they usually are: order IDs.
- **Email addresses.**

Two flags change the tradeoffs:

- `--aggressive` also scrubs IPv4 addresses, phone numbers, and UUIDs.
  These are off by default because they're often the useful part of a
  log — but if the log is leaving your company, you probably want them
  gone.
- `--keep-email-domain` turns `jane.doe@example.com` into
  `[REDACTED:email]@example.com`, for when "which company is this user
  from" is the whole point of the log line.

And `--check` prints counts by type instead of the scrubbed text, exiting
1 if anything was found and 0 if the input is clean. That's the
pre-commit / CI gate mode:

```bash
$ scrub-that --check examples/dirty.log
anthropic-key: 1
aws-access-key: 1
basic-auth: 1
bearer-token: 1
credit-card: 1
email: 1
github-token: 1
google-api-key: 1
jwt: 1
openai-key: 1
private-key: 1
secret: 1
slack-token: 1
url-credentials: 1
$ echo $?
1
```

## Honest limitations

This is pattern matching, not a guarantee. It catches the shapes listed
above; it will miss a secret in a format it doesn't know, a password split
across lines, an unlabeled base64 blob, or a passphrase with spaces that
nobody quoted. The generic-assignment rule cuts both ways: it can
over-redact innocent `token=` values in prose, and it can't see a secret
whose key is named something innocent like `config_value_3`.

Phone detection only covers formatted numbers (the `+1 415-555-0132` /
`(415) 555-0132` shapes), not bare digit strings, because bare digit
strings are usually IDs. A private key block needs its `END` line to be
recognized as a block.

So: run it, then eyeball the diff before you share. It takes ten seconds
and it's the part that actually keeps you safe. And if you already pasted
the unscrubbed version somewhere, scrubbing the next copy doesn't help —
rotate the secret.

If it misses something it should have caught, or redacts something it
shouldn't have, an issue with a (fake!) example is genuinely useful.

## License

MIT
