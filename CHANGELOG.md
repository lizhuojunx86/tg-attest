# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning is [semantic](https://semver.org/), with the pre-1.0 caveat that `0.x` minor bumps
may break the API.

## [Unreleased]

## [0.3.0] - 2026-12-16

All program output is now in English: verification check names, the text and `--json`
output of the CLI, argparse help, and every error and exception message. This release
changes strings only. Canonicalization, the hash chain, the Merkle tree and timestamp
verification are untouched.

### Breaking changes

- **The ten verification check names changed.** They are the entries of
  `BUNDLE_REQUIRED_CHECKS` and `TOKEN_REQUIRED_CHECKS`, the keys of `checks` and the
  entries of `missing` in `cli --json` output, and the lines of the text output. Code that
  looks a check up by name needs the new names; see the migration table below.
- **The `attestations` keys changed.** Same table.
- **Text output wording changed.** The verdict line is `PASS` or `FAIL`. Qualified status
  reads `yes`, `no` or `not checked`. A required check that did not run is shown as
  `required check did not run`. The signing time line is `TSA signing time:`, and the
  conclusion reads `Conclusion: this record existed in exactly this form before <time>.`
  The three header lines now read `Decision seq=… decided at …`, `actor … model …` and
  `evidence: N, gates: N`.
- **All message text is English.** This covers `errors` in verification results, problems
  returned by `Ledger.verify()`, `ProfileViolation`, `ValueError` and `TypeError`
  messages, `Anchor.qualified_reason`, write-time check errors, and the `unavailable` and
  `warnings` text in newly built EUTL snapshots. If your code matches on message text,
  match on the exception type or on structured fields instead.
- **Newly exported bundles carry English explanatory text** in the `_verify` block
  (`note`, `warning`, `binding`) and in `eutl_attestation` (`reason`,
  `_not_covered_by_timestamp`). None of these fields is hashed or signed.

### Not changed

- Records and disclosure bundles written by 0.2.x verify under 0.3.0 with the same result.
  None of the changed strings is part of hashed or signed content: check names, messages and
  the `_verify` block sit outside `record_hash`, the Merkle tree and `epoch_hash`, and
  `qualified_reason` was already excluded from `AnchorAttestation` so that wording could
  change. The pinned-hash test
  `test_an_epoch_without_an_attestation_hashes_exactly_as_it_did_before` and the shipped
  0.1.0-era bundle in `examples/verify-me/` both pass unchanged.
- During this release, bundles exported by 0.2.2 (plain, with an eIDAS attestation, with a
  binding epoch, and unanchored) were verified by both 0.2.2 and 0.3.0 with identical
  results, and an AST comparison against 0.2.2 with all string constants masked showed no
  other code change.
- `fixtures/decision_0000.json` and `reference/decision_0000.json` are unchanged byte for
  byte and keep their original Chinese `_verify.note`. `fixtures/` is the evidence that a
  0.1.0-era bundle still verifies.
- In `examples/verify-me/decision_0000.json`, the copy the README asks readers to verify,
  exactly one field changed: `_verify.note` is now in English. `_verify` is outside every
  hash and signature, so the ten checks, the README digest and `epoch_000.tsr` are all
  unchanged. `test_shipped_bundle_matches_the_fixture` asserts that this field is the only
  difference between the two copies.

### Added

- `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1), and issue and pull
  request templates.
- Contributions are accepted under the Developer Certificate of Origin: every commit in a
  pull request carries a `Signed-off-by` line.
- `tests/test_no_cjk.py` fails if a CJK character (U+4E00 to U+9FFF) appears in a string
  literal under `src/tg_attest/`, or anywhere in `README.md`, `CHANGELOG.md` or `docs/`.
  The migration table below is the one exempt block.

### Documentation corrections

- `docs/claims-evidence.md` row 7 gave the shipped bundle as 8382 bytes. That is the size of
  `reference/decision_0000.json`; the copy in `fixtures/` is 8410 bytes, and the one in
  `examples/verify-me/` is 8434 bytes after the English note. The README claim ("8 KB")
  still holds.
- The README sample output is re-pasted from a real run. The last line, the TSA
  certificate's full subject, is omitted and the README says so.
- `docs/threat-model.md` now states that the `_verify` block is unauthenticated text that a
  verifier must not act on.
- Dates in the README are written in ISO 8601, and existing English text follows Canadian
  spelling (-ize, "licence" as a noun).

### Migration table

Check names. At bundle level, each token check name carries the `timestamp/` prefix.

<!-- cjk-allowed:begin -->
| 0.2.x | 0.3.0 |
|---|---|
| `记录内容哈希自洽` | `record content hash is self-consistent` |
| `记录满足所声明的完整性档案` | `record satisfies its declared integrity profile` |
| `Merkle 包含证明有效` | `Merkle inclusion proof is valid` |
| `时间戳/` (prefix) | `timestamp/` (prefix) |
| `eContentType 为 id-ct-TSTInfo` | `eContentType is id-ct-TSTInfo` |
| `messageImprint 匹配 epoch_hash` | `messageImprint matches epoch_hash` |
| `EKU 仅含 timeStamping` | `EKU contains only timeStamping` |
| `EKU 扩展为 critical` | `EKU extension is critical` |
| `signedAttrs.message-digest 匹配内容` | `signedAttrs.message-digest matches content` |
| `TSA 签名有效` | `TSA signature is valid` |
| `证书链至可信根` | `certificate chains to a trusted root` |

`attestations` keys:

| 0.2.x | 0.3.0 |
|---|---|
| `eIDAS 合格状态（记录方声明，未经本工具验证）` | `eIDAS qualified status (declared by the record keeper, not verified by this tool)` |
| `eIDAS 合格状态（已被下一个 epoch 的时间戳覆盖）` | `eIDAS qualified status (covered by the next epoch's timestamp)` |
| `⚠ 绑定校验` | `⚠ binding check` |
| `eIDAS 合格状态（用你提供的快照独立复算）` (`cli --eutl`) | `eIDAS qualified status (recomputed from your snapshot)` |
| `⚠ 声明与复算不一致` (`cli --eutl`) | `⚠ declared status differs from recomputed status` |

Text output:

| 0.2.x | 0.3.0 |
|---|---|
| `通过` / `失败` | `PASS` / `FAIL` |
| `是` / `否` / `未查` | `yes` / `no` / `not checked` |
| `必需检查未执行` | `required check did not run` |
| `TSA 签名时间：` | `TSA signing time:` |
| `结论：该记录在 <time> 之前即以此形态存在。` | `Conclusion: this record existed in exactly this form before <time>.` |
<!-- cjk-allowed:end -->

## [0.2.2] - 2026-09-16

### Added

- **Anchoring verdicts are bound into the hash chain (issue #3).** `Ledger.attach_anchor()`
  writes the result of an anchoring back into its epoch and queues its eIDAS qualified-status
  verdict. The next `seal_epoch()` writes the verdict into the hashed content of the **next**
  epoch, so it is covered by the next anchoring's timestamp. Changing any field of the verdict
  makes the next epoch's timestamp fail verification.

  Why it moves one epoch later instead of being written in place: the verdict can only be
  worked out once the token (which carries the TSA signing certificate) is back, and
  `epoch_hash` is the **input that gets stamped**. Writing to it afterwards would invalidate
  the timestamp just received. `tsa_token` is under the same constraint, and this project has
  already been caught by it once.

  - New `AnchorAttestation`. Besides the verdict it pins `anchored_hash`, `token_sha256` and
    `eutl_snapshot_sha256`. `epoch_id` alone is not enough: the verdict says "the issuer of
    that token was qualified at the time", and without naming the token, the same claim could
    be made again about a different one.
  - `Ledger.verify()` checks that the verdict points at the actual hash of the previous epoch
    and at the token actually stored there. Otherwise the hash would protect a piece of free
    text that cannot be changed, not a statement about this chain.
  - `Ledger.unbound_anchor_count()`: the number of verdicts made but not yet covered by any
    epoch hash. A ledger always has at least one (the most recent). That is inherent in the
    structure and has to be visible.
  - `export_bundle(..., include_binding=True)` includes the binding epoch and its token, so an
    auditor can verify the verdict themselves. If the verdict is not yet covered it raises,
    rather than quietly exporting a bundle that looks protected and is not. Off by default;
    each extra token adds a few KB.
  - `verify_bundle` checks the binding. The result goes into `attestations` and **not** into
    `BUNDLE_REQUIRED_CHECKS`: whether a TSA is qualified is a legal classification and should
    not decide whether a disclosure bundle is technically valid.
  - `examples/e2e.py` uses `attach_anchor` instead of touching `Ledger._epochs` directly.

  **Backward compatibility**: when there is no verdict, the key is absent from the hashed
  dictionary altogether. `verify_bundle` builds an `EpochSeal` from the epoch dictionary in the
  bundle. Had the new field taken part in the hash with a default value, bundles from 0.1.0,
  which lack the key, would have gained a null, their hash would have changed, and **every
  bundle already issued would have stopped verifying**. The 0.1.0 bundle in this repository
  still verifies, and a dedicated test watches for that. In the other direction, deleting a
  verdict that was there is detected.

- **eIDAS qualified status, recorded at stamping time (issue #2).** `anchor_hash()` and
  `AnchorQueue` accept an EU trusted list snapshot and determine whether the TSA was a
  qualified time-stamping service at the moment of `genTime`. The result goes into
  `Anchor.tsa_qualified`, `eutl_ref`, `qualified_checked_at` and `qualified_reason`. These
  fields had been defined but never filled.

  Why at stamping time: qualified status can be suspended or withdrawn, and each time a TSP
  rotates a key, the list gains a new entry with its own status history. The same question
  asked at different times gets different answers, and only the answer at the moment of
  stamping is right. This is the library's own point-in-time argument, applied to its trust
  root.

  - `tg_attest.eutl`: the lookup. **Zero dependencies**, runs on the write path, and is
    covered by the static checks in `test_zero_deps.py`. The lookup makes no network request.
  - `tg_attest.eutl_build`: builds the snapshot. Needs the new `[eutl]` extra (`lxml`, used
    only for exclusive c14n). `python -m tg_attest.eutl_build -o snap.json`.
  - The decision procedure implements ETSI TS 119 615 V1.3.1 clauses 4.6 and 4.7, step by
    step; see [`docs/eutl.md`](docs/eutl.md).
  - The trust root is the 6 certificate digests published in OJ C/2026/1944, pinned in the
    code. Digests rather than certificates, so the trust root is small enough to check by eye
    against the Official Journal.
  - `export_bundle(..., anchor=a)` writes the declaration into the disclosure bundle.
    `verify_bundle` reports it as declared but does **not** add it to the required checks.
    `cli --eutl` recomputes it independently with the auditor's own snapshot and reports any
    difference.

  The three values match `verified_at_write`: `None` means "not checked", not "not
  qualified". Turning a network failure into a legal conclusion is the most dangerous way
  for this feature to fail, and Ireland's list really was unreachable in a measured build.

### Fixed

- **The enveloped-signature transform removed the text node after Signature.** The transform
  omits the Signature element and its subtree, not the text that follows it; `lxml`'s
  `remove()` deletes the `tail` as well. Lists whose signer put the newline on
  `Signature.tail` (the Netherlands) therefore failed the digest and the signature check,
  while lists that put it on the preceding sibling's `tail` (Germany, Austria) were
  unaffected. The same code failed silently for some Member States, and the symptom looked
  like a problem with their list. The regression test
  `test_the_enveloped_transform_must_not_eat_the_tail` covers three tail shapes, and was
  confirmed to fail when the fix is reverted.

### Changed

- `cli --json` output gains an `attestations` key. It is kept apart from `checks` and does
  **not** count towards `ok`: qualified status is not protected by the timestamp, unlike every
  other check, and whether a TSA is qualified is a legal classification that should not be a
  condition for technical validity. A bundle stamped by a non-qualified TSA is fully valid;
  the burden of proof simply stays with the party that issued it. Callers that parse
  `--json` against a fixed set of keys need to follow.

### Known gaps

Recorded honestly, not treated as solved:

- The verdict from the most recent anchoring is always unbound, because there is no next
  epoch to hash it yet. This is inherent in the structure and reported by
  `Ledger.unbound_anchor_count()`. Usage that never calls `attach_anchor` is not protected
  either; there the verdict remains a declaration.
- There is no official historical archive of the trusted lists. When an auditor recomputes
  with today's snapshot and the result differs from the bundle's declaration, "the status
  changed" cannot be told apart from "the declaration is false".
- The double evaluation in TS 119 615 PRO-4.7.4-06 is done only once, and a certificate with
  no `C=` falls back to scanning all lists. Both are deliberate deviations from the
  specification, written down in `docs/eutl.md` rather than hidden in the code.

### Documentation corrections

- `docs/claims-evidence.md` claimed nine required bundle checks. There are ten — the
  integrity-profile check took the count from nine to ten when it was added, the README was
  updated and this table was not. `len(BUNDLE_REQUIRED_CHECKS) == 10`. The table carries its own
  standing rule to re-check whenever the README changes, and that rule was not followed, so the
  row records the miss rather than quietly reading correctly.

## [0.2.1] - 2026-09-16 [not released]

Tagged while recovering from the 0.2.0 mistake, and burned by the next gate in
line: tests/test_version.py requires every git tag to have a CHANGELOG section,
and v0.2.0 had none at this tag's tree. Nothing was published.

## [0.2.0] - 2026-09-16 [not released]

Tagged before its CHANGELOG section existed. The release gate refused to
publish, and tag protection refuses the deletion, so the number is burned.
Nothing was published. The content described below shipped as 0.2.2.

## [0.1.0] — 2026-08-05

First packaged release. The reference implementation had been working end to end against three
live TSAs; turning it into a package surfaced six defects in the verification path, all of which
made verification report success when it should have reported failure. They are listed under
Fixed because a library about accountability should say what was wrong with it, including in
code that never shipped.

### Added

- `tg_attest` package, src-layout. Public API: `Ledger`, `EvidenceRef`, `GateVerdict`,
  `DecisionRecord`, `EpochSeal`, `anchor_hash`, `AnchorQueue`, `verify_token`, `verify_bundle`,
  `export_bundle`.
- **Integrity profiles.** A record declares which profile it follows; the profile name is part
  of the hashed body and so cannot be downgraded afterwards. `minimal` requires `actor.id`,
  `model.id`, `inputs_hash`, `output_hash`. `eu-ai-act` additionally requires at least one
  evidence item and one gate, with `source_id` / `as_of` / `observed_at` / `value_hash` present
  on every evidence item. `Ledger.append()` raises `ProfileViolation` rather than store a record
  that misses its own declaration; `verify_bundle()` re-checks the same rules offline as one of
  the ten required checks.

  This closes the one gap no amount of hashing can: `record_hash` is computed after the fields
  are assigned, so a record whose evidence was never populated hashes, chains, seals and
  timestamps perfectly while containing nothing. It does **not** detect choosing `minimal` where
  `eu-ai-act` was warranted — that is a legal classification, documented as out of scope in
  `docs/threat-model.md`.
- `examples/verify-me/` — a real disclosure bundle, its CA, and the raw `.tsr`, so anyone can
  verify the claims in the README in about thirty seconds, with or without installing anything.
  A dedicated CI workflow runs both routes plus their negative controls on every push.
- `python -m tg_attest.cli` — standalone bundle verifier. Exit code 0 on a full pass, 1
  otherwise. `--json` for machine consumption, now including a `missing` field.
- Zero required dependencies for the write path (`record.py`, `anchor.py`). Verification path
  under the `[tsa]` extra. Enforced by a CI job that installs without extras in a clean
  environment, and by static tests that reject any module-level third-party import.
- `TOKEN_REQUIRED_CHECKS` / `BUNDLE_REQUIRED_CHECKS` — a static list of checks that must all be
  present and true. Replaces a verdict computed from whatever checks happened to run.
- Write-time anchor verification: with `[tsa]` installed, `anchor_hash()` confirms the returned
  token stamps the submitted digest and echoes the nonce. Result recorded on
  `Anchor.verified_at_write` as `True` / `False` / `None` (not checked).
- `Ledger.unsealed_count()` — records not yet covered by any epoch, i.e. the current exposure
  window. Monitor it.
- `Ledger.verify()` now checks epoch coverage: contiguity, inverted ranges, and epochs
  referencing records that do not exist.
- Documentation: `docs/article12.md`, `docs/threat-model.md`, `docs/fail-open-audit.md`,
  `docs/mutation-testing.md`, `docs/claims-evidence.md`, `SECURITY.md`.
- 837 offline tests plus 9 network tests (deselected by default, run nightly in CI).
- Offline fixtures that do not expire, because certificate validity is checked against the
  genTime frozen inside the token rather than the wall clock.
- **Automated release pipeline.** Pushing a `vX.Y.Z` tag runs the full CI matrix, builds, and
  publishes — no tokens anywhere, using PyPI Trusted Publishing (OIDC) with separate `testpypi`
  and `pypi` environments. Every artifact carries a PEP 740 attestation binding it to the commit
  and workflow run that produced it.

  Between TestPyPI and PyPI there is a gate that does the thing this library is about: it
  installs the just-published version from a real index into a clean virtualenv on 3.11 and
  3.13, runs both README reproduction commands against the shipped disclosure bundle, and checks
  three negative controls — a tampered bundle must be rejected, a missing trust root must not
  pass, and the zero-dependency install must contain no crypto libraries. PyPI is not touched
  unless all of that succeeds. Shipping a release that cannot verify its own evidence would be
  the most embarrassing possible failure for this package.
- **Single source of version truth.** The version comes from the git tag via setuptools-scm;
  `__version__` reads package metadata. There is no version string in `pyproject.toml` or
  `__init__.py` to keep in sync, and `tests/test_version.py` fails if one reappears, if a tag
  has no CHANGELOG section, or if a non-tagged build reports a clean release number.
  Two things make the ordering of setup steps stop mattering. A **preflight** stage runs before
  anything else and exchanges a real OIDC token for an upload token on both indexes — discarding
  it immediately — so a missing Trusted Publishing configuration fails in about twenty seconds
  with a pointer to the exact setup step, rather than after ten minutes at the last job with a
  tag already spent. And a **dry run** (manual trigger, on by default) walks the entire path
  except PyPI, publishing a `X.Y.Z.devN` version to TestPyPI, so the whole release can be
  rehearsed without a tag.

  `skip-existing` is set on the TestPyPI upload only. TestPyPI is a draft index and re-running a
  pipeline should not fail because the last attempt already uploaded. It is deliberately absent
  on the PyPI upload, where an existing version must fail loudly — a silent no-op there would
  read as a successful release.
- `RELEASE.md` — the setup that only the maintainer can perform, each step with its URL, the
  exact field values, and why it cannot be automated; the routine for every release after that;
  and a diagnosis-and-recovery section covering what to check, how to tell whether a version is
  still reusable, and the exact commands to re-push a tag.

### Fixed

Six defects in the verification path. Every one of them failed in the direction of accepting
evidence that should have been rejected.

- **`verify_bundle` reported success for a garbage timestamp.** The verdict was
  `all(checks.values())`; when token parsing raised, no timestamp checks were produced and
  `all()` over the two surviving record-level checks returned `True`. `all({})` is also `True`.
  Demonstrated with a real DigiCert bundle verified against an unrelated FreeTSA root: the CLI
  printed its pass verdict and exited 0. Replaced with the static required-checks list; a missing entry is
  now a failure, and any recorded error forces failure.
- **Two of the three default TSAs never had their signatures verified.** DigiCert and Sectigo
  sign with `rsassa_pkcs1v15`, whose OID does not bind a hash, so
  `si["signature_algorithm"].hash_algo` raised `ValueError` before the signature check ran.
  Combined with the defect above, the result was a pass. Now falls back to
  `SignerInfo.digestAlgorithm` per RFC 5652 §5.3.
- **Signing-certificate validity was not checked at genTime.** `_chain_ok` validated each
  issuer's window but never the leaf's, so a timestamp generated before its certificate was
  issued, or after it expired, was accepted. RFC 3161 §2.4.1 requires it.
- **Unknown digest algorithms defaulted to SHA-256.** `_HASH.get(algo, hashes.SHA256)` turned
  "I don't recognize this" into "assume SHA-256". Now rejects.
- **Signer lookup fell back to the first certificate.** When `SignerInfo.sid` matched nothing,
  verification proceeded against `certs[0]` — a certificate the signer never claimed. The
  lookup also compared serial numbers alone, which are unique only per issuer. Now compares
  issuer and serial, and returns no signer rather than a guess.
- **`verify_inclusion` treated any non-`"L"` side value as "right".** The `"R"` literal was
  never actually compared. Unknown side values are now rejected.

Also fixed, outside the verification path:

- `anchor_hash()` stored whatever token came back without checking it, and derived the nonce
  deterministically from the digest (`sha256(digest + b"nonce")[:8]`) while never verifying the
  echo — so the nonce provided no replay protection at all. Now `secrets.randbits(64)` with
  echo verification.
- `_read_tlv` used `buf[i:i+n]` with no bounds check, silently returning short data for
  truncated DER. Now raises, and rejects indefinite-length encoding.
- `parse_tsr` treated everything after `PKIStatusInfo` as the token, including trailing
  garbage. The token must now be exactly one well-formed SEQUENCE.
- `export_bundle` silently wrote bundles with no timestamp — permanently unverifiable, with no
  warning at export time. Now raises unless `allow_unanchored=True`.
- `export_bundle` used `json.dump(..., default=str)`, which would silently stringify an
  unserializable value and produce a bundle whose content no longer matched its hash. The
  symptom would have been a hash mismatch months later. Removed.
- `Ledger.verify()` did not check epoch coverage, so a gap between epochs left records covered
  by no Merkle root and therefore anchored by nothing.
- `Ledger.verify_disclosure()` raised on malformed input instead of returning `False`, so
  `if verify_disclosure(b):` crashed rather than taking the else branch.

### Changed

- `Ledger.verify_disclosure()` documents that it checks structure only and never the timestamp.
  Its `True` does not mean a bundle is admissible.
- `verify_token` with no `ca_bundle` no longer writes a placeholder string into `checks`. The
  chain check is reported in `missing`, because it did not run.
- `AnchorQueue.flush()` logs through `logging` instead of printing.
- Removed `anchor.verify_token()` — same name as `verify.verify_token()`, strictly weaker
  (`signature_verified: False`), and it imported `asn1crypto` inside the zero-dependency write
  path.
- Removed `anchor.selftest_against_openssl()`; the byte-for-byte comparison now lives in
  `tests/test_tsq.py`, which also keeps `subprocess` out of the shipped package.

### Documentation corrections

Five claims in the README were corrected in the direction of claiming less. See
`docs/claims-evidence.md` for the full table.

- "Records emit as OTel span attributes" — no such code exists; the export is not implemented.
- "full reconstructability" — Article 12 requires automatic event logging, not that.
- "They don't need this library" — true for the timestamp via openssl, not for the Merkle proof.
- The sample CLI output showed six of nine checks and a timestamp format the tool does not emit.
- "uses nothing but the standard library" — requires nothing but; will use `asn1crypto` for the
  write-time check if it is already installed.

[Unreleased]: https://github.com/lizhuojunx86/tg-attest/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/lizhuojunx86/tg-attest/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/lizhuojunx86/tg-attest/compare/v0.1.0...v0.2.2
[0.1.0]: https://github.com/lizhuojunx86/tg-attest/releases/tag/v0.1.0
