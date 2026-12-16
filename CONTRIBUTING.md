# Contributing

Thanks for taking a look. This is a single-maintainer project, so this page is short.

## Reporting a problem

- **Security defects**: follow [SECURITY.md](SECURITY.md). Please don't open a public issue.
- **Bugs**: open an issue with the version, what you ran, what you expected and what happened.
  A bundle or token that reproduces it helps most. Remove anything confidential first.
- **Claims that don't hold**: if the README or a document says something this repository
  cannot back, open an issue. [docs/claims-evidence.md](docs/claims-evidence.md) lists the
  evidence for each claim, so you can point at the row that is wrong.

## Code changes

Please open an issue before writing code, so we can agree on the approach first.

Every commit in a pull request needs a `Signed-off-by` line certifying the
[Developer Certificate of Origin](https://developercertificate.org/). `git commit -s` adds it.
Signing off confirms that you have the right to submit the change under this project's licence
(Apache-2.0).

## Working on the code

```console
$ python -m venv .venv && . .venv/bin/activate
$ pip install -e ".[tsa,eutl,dev]"
$ pytest                     # offline; tests marked network are deselected
$ ruff check src tests
```

A few rules the test suite enforces:

- The write path (`record.py`, `anchor.py`, `eutl.py`) requires nothing outside the standard
  library.
- Cryptography is never hand-written. Signature and certificate checks go through
  `cryptography` and `asn1crypto`.
- Nothing that was hashed may contain its own hash result.
- Program output and user-facing documents are in English (`tests/test_no_cjk.py`).
- When a README claim changes, `docs/claims-evidence.md` changes with it.

Everyone taking part is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
