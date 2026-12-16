# Claim-by-claim evidence table

Every factual assertion in `README.md`, `docs/article12.md` and `docs/threat-model.md`, with
what backs it. This project sells verifiability; a claim in the README that does not survive
checking damages the whole argument more than a missing feature would.

Status values: **Holds** (test or measurement backs it) · **Holds, qualified** (true within a
stated limit) · **Corrected** (was wrong, README changed) · **Unverifiable here** (true or not,
this repo cannot show it).

---

## README.md

| # | Claim | Evidence | Status |
|---|---|---|---|
| 1 | "no code dependency between them" (TraceGuard) | `test_no_traceguard_dependency` greps every shipped module for `import traceguard` | **Holds** |
| 2 | "records the point-in-time state of every piece of evidence" | `EvidenceRef` carries `as_of` + `observed_at` + `value_hash`; `test_append_preserves_evidence_and_gates`, `test_A_evidence_tampering_is_caught` | **Holds** |
| 3 | "chains the records so nobody can edit one" | `test_A_*` (11 field-level cases), `test_B_resealed_middle_record_caught_by_forward_chain` | **Holds** |
| 4 | "anchors the chain to an RFC 3161 timestamp so nobody can rewrite all of them either" | `test_C_last_record_resealed_is_caught_by_the_sealed_merkle_root`; the counter-case is asserted explicitly in `test_B_rebuilding_the_whole_tail_defeats_the_chain` | **Holds** |
| 5 | "across 2,163 earnings records, 41.4% of `epsActual` values differ between first-seen and final, and 15.3% of the 2,163 differ enough to flip a long-entry decision" | Measurement from the TraceGuard project on a commercial feed, and published there rather than only asserted: 896/2163 differ, 332/2163 flip, both recomputable from committed data with `python analysis/eps_revision.py`, with the decision rule and a twelve-item limitations section in [the method doc](https://github.com/lizhuojunx86/traceguard/blob/main/docs/eps-revision-methodology.md). No code in *this* repo reproduces it. | **Corrected** → the earlier wording, "15.3% **of those**", made the 896 differing records the denominator instead of the 2,163. That describes a different and smaller quantity: 15.3% of 896 is 137 records, where 332 actually flip. The true conditional rate is 332/896 = 37.1%. Both headline rates are over the same 2,163. Now verifiable in the sibling repo, though still not here |
| 6 | "EU AI Act Article 12 has required full reconstructability of algorithmic decisions since August 2, 2026" | Both halves were wrong, at different times. "Full reconstructability" is not what Article 12 says: it requires automatic recording of events (logs) enabling traceability. The date was right when written and stopped being right on 2026-07-27, when the Digital Omnibus (Regulation (EU) 2026/1744) moved Chapter III for Annex III standalone systems from 2026-08-02 to 2027-12-02, and Annex I embedded systems to 2028-08-02. What took effect on 2026-08-02 is Article 50 transparency, not Article 12. | **Corrected twice** → wording on 2026-08-09; date on 2026-08-18, now "from 2027-12-02" (written "from 2 December 2027" until the 0.3.0 switch to ISO 8601 dates) |
| 7 | "One JSON file, 8 KB" | `examples/verify-me/decision_0000.json` is 8434 bytes and `fixtures/decision_0000.json` 8410; they differ only in the unhashed `_verify.note`, translated to English in 0.3.0 (`test_shipped_bundle_matches_the_fixture`). Until 2026-12-16 this row said 8382, which is the size of `reference/decision_0000.json`, not a shipped copy. | **Holds** |
| 8 | "They verify it with a CA certificate they obtain themselves" | `test_bundle_carries_no_ca_certificate`; `verify_bundle(b, None)` refuses to pass | **Holds** |
| 9 | "They don't need this library, your database, or your cooperation" | The *timestamp* verifies with stock `openssl ts` (`test_token_written_to_disk_is_a_valid_tsr`). The *Merkle proof* does not — it needs this library or a reimplementation from the documented spec. | **Corrected** → now says the timestamp needs only openssl, and the proof needs either this library or ~40 lines from the spec |
| 10 | Sample CLI output block | Showed 6 check lines; the CLI prints 9. Timestamp format also differed (`Z` vs `+00:00`, no milliseconds). On 2026-12-16 (0.3.0) the output became English and the block was re-pasted from a real run. The last line (the TSA certificate's full subject) is left out, and the README says it is. `test_readme_transcript_matches_actual_output` compares the verdict line and all ten check lines with a live run; `test_readme_shows_every_required_check` checks every required check is quoted; `test_breaking_the_bundle_fails_as_the_readme_says` reproduces the `✗ record content hash is self-consistent` failure the README describes. | **Corrected** → replaced with actual verbatim output; re-pasted for the English output in 0.3.0 |
| 11 | "Ten checks, each independent" | `len(BUNDLE_REQUIRED_CHECKS) == 10`; `test_every_link_in_the_chain_is_actually_checked` names all ten | **Holds** — this row said nine until 2026-08-09. The integrity-profile check took the count to ten when it was added; the README was updated and this table was not, which is the exact failure the standing rule at the bottom exists to prevent. Recorded rather than quietly corrected |
| 12 | "Exit code 1 on any failure" | `test_cli_exit_one_without_ca`, `test_cli_exit_one_on_tampered`, `test_cli_exit_zero_on_valid` | **Holds** |
| 13 | "one decision can be disclosed without exposing the rest of the epoch" | `test_bundle_does_not_contain_other_records`; `test_disclose_from_an_earlier_epoch_uses_the_right_span_and_index` | **Holds** |
| 14 | "`as_of` and `observed_at` are separate fields on purpose" | Both are distinct fields on `EvidenceRef`; `test_append_preserves_evidence_and_gates` pins both | **Holds** |
| 15 | "It doesn't make your AI correct" | Statement of scope, and an accurate one | **Holds** |
| 16 | "It doesn't parse model output into claims" | No LLM, no heuristics anywhere in `src/` | **Holds** |
| 17 | "Records emit as OTel span attributes, so run both" | **No OTel code exists.** The only mention is an unimplemented item in `record.py`'s TODO list. | **Corrected** → now states OTel export is not implemented and names what to do instead |
| 18 | "The bundled default TSAs are **not** eIDAS qualified" | FreeTSA, DigiCert, Sectigo are absent from the EU Trusted List; `DEFAULT_TSAS` carries the warning | **Holds** |
| 19 | "Article 41(1) means a non-qualified timestamp is still admissible" | eIDAS Art. 41(1): a timestamp shall not be denied legal effect solely for being electronic or non-qualified | **Holds** |
| 20 | "Article 41(2) means only a qualified one shifts the burden of proof" | eIDAS Art. 41(2): qualified timestamps enjoy a presumption of accuracy of time and integrity of data | **Holds** |
| 21 | "pip install tg-attest — writing path, zero dependencies" | `dependencies = []`; CI `zero-deps` job installs without extras in a clean env and runs the whole write path; `test_write_path_has_no_module_level_third_party_import` | **Holds** |
| 22 | "The write path … uses nothing but the standard library" | True for *required* dependencies. Since the write-time token check was added, `anchor.py` will use `asn1crypto` **if it is already installed**, via a function-local import guarded by `except ImportError`. | **Corrected** → added "requires nothing but", and a sentence describing the optional check |
| 23 | "The request encoder is byte-for-byte identical to `openssl ts -query -sha256 -cert`, verified in CI" | `test_matches_openssl_ts_query` over 5 payloads; the CI job additionally fails if that test was skipped | **Holds** |
| 24 | "Signature verification is not hand-rolled" | `verify.py` uses `asn1crypto` + `cryptography` throughout; the only hand-written DER is the *request* encoder, which is byte-compared against openssl | **Holds** |
| 25 | "Working end to end against three live TSAs" | `test_network.py`, 9 tests against FreeTSA / DigiCert / Sectigo, all passing. **This was false at the last review** — two of the three never had their signatures verified (see `docs/mutation-testing.md`). It is true now. | **Holds** |
| 26 | "Apache-2.0. Copyright Zhuojun Li and contributors." | `LICENSE`; `pyproject.toml` `license = "Apache-2.0"`, `authors`. As of 2026-12-16 (release 0.3.0), every commit in the repository was authored by Zhuojun Li (older commits record the name as "Li Zhuojun"). Of the 38 commits at that date, 29 carry a `Co-Authored-By` trailer naming Claude, an AI coding assistant; no other person has contributed code. Check: `git log --all --format='%an' \| sort \| uniq -c`; `git log --all --oneline \| wc -l`; `git log --all -i --grep='co-authored-by: claude' --oneline \| wc -l` | **Holds** |
| 27 | "The stamping-time lookup … makes no network call" | `eutl.py` is in `test_zero_deps.py`'s `WRITE_PATH_MODULES` static scan; `test_eutl_lookup_module_has_no_third_party_imports`; the verdict is an index lookup plus a time-interval comparison | **Holds** |
| 28 | "Changing any field of a recorded verdict fails the chain, and a record without one hashes exactly as it did in 0.1.0" | `test_tampering_with_any_attestation_field_changes_the_binding_epoch_hash`, `test_removing_the_attestation_entirely_is_also_detected`, `test_an_epoch_without_an_attestation_hashes_exactly_as_it_did_before`, `test_the_shipped_v0_1_0_disclosure_bundle_still_verifies_offline` | **Holds** |
| 29 | "Of nine public free endpoints tested …, none is qualified" | Re-measured 2026-10-16 against a verified snapshot (LOTL sequence 397, snapshot SHA-256 `d1700e6a…c85d`; first measured 2026-08-16, LOTL 390): each endpoint's signing certificate looked up in the trusted list, 9/9 not qualified, 0/9 unchecked. Endpoint list and the Actalis case are in `docs/eutl.md`. Since August the Entrust URL returns a Sectigo-signed token, and five of the nine companies hold `granted` QTST entries under other CAs. Endpoint certificates and list status both drift, and this repo pins neither. | **Unverifiable here** (dated measurement) |

## docs/article12.md

| Claim | Evidence | Status |
|---|---|---|
| Article 12 applies to high-risk systems from 2027-12-02 (Annex III standalone) and 2028-08-02 (Annex I embedded) | AI Act Chapter III application date as amended by the Digital Omnibus, Regulation (EU) 2026/1744, published in the OJ 2026-07-24 and in force 2026-07-27 | **Corrected** → the doc said 2026-08-02 |
| Article 19 sets a 6-month minimum log retention | AI Act Art. 19 | **Holds** |
| Article 26(6) — deployers keep logs ≥ 6 months | AI Act Art. 26(6) | **Holds** |
| Longer retention for some Annex III categories | Deliberately hedged — the doc says "check the regime that applies to you rather than assuming a single number" rather than naming a figure | **Holds, qualified** |
| The library does **not** cover retention, access control, identity attribution | Accurate: no storage backend, no authz, `actor` is an unvalidated dict | **Holds** |
| "12(2)(d) — not covered" | `actor.id` is never checked against anything | **Holds** |
| Reconstructability caveat for non-deterministic models | Statement of scope | **Holds** |

## docs/threat-model.md

| Claim | Evidence | Status |
|---|---|---|
| Editing one record is caught | `test_A_*` | **Holds** |
| Editing + rehashing is caught by the forward chain | `test_B_resealed_middle_record_caught_by_forward_chain` | **Holds** |
| Rebuilding the whole chain defeats hashing alone | `test_B_rebuilding_the_whole_tail_defeats_the_chain` asserts the failure | **Holds** |
| Only the anchored Merkle root catches a tampered last record | `test_C_*` (both directions) | **Holds** |
| The `_verify` block is unauthenticated text outside every hash and signature | `examples/verify-me/decision_0000.json` differs from `fixtures/` only in `_verify.note` and both verify (`test_shipped_bundle_matches_the_fixture`, `test_cli_route_actually_verifies`, `test_fixture_bundle_verifies`); `verify_bundle` never reads `_verify` | **Holds** |
| Bundle carries no CA certificate | `test_bundle_carries_no_ca_certificate`, `test_export_bundle_roundtrip_keeps_token_out_of_the_epoch` | **Holds** |
| "The write path does not verify the token it receives" | **No longer true.** Fixed this round: `_verify_at_write` checks messageImprint + nonce echo when `[tsa]` is present. | **Corrected** → section rewritten to describe the remaining gap (no `[tsa]` ⇒ no check) |
| Nonce provides no replay protection | **No longer true.** `secrets.randbits(64)` + echo verification. | **Corrected** |
| No CRL/OCSP checking | Accurate; `_chain_ok` does no revocation checking | **Holds** |
| Signing certificate validity checked at genTime | `test_regression_leaf_cert_validity_checked_at_gentime`, `test_issuer_expired_at_gentime_is_rejected` | **Holds** |
| RSASSA-PSS not supported | `_verify_sig` handles PKCS#1 v1.5 and ECDSA only; fails closed | **Holds** |
| Everything is SHA-256; long archives need re-anchoring | Accurate; no re-timestamping implemented | **Holds** |
| In-memory `Ledger` has no durability or concurrency control | Accurate | **Holds** |

---

## Corrections applied to README.md

Five, all in the direction of claiming less:

1. **OTel** — "Records emit as OTel span attributes" removed. There is no such code. Replaced
   with a statement that the export is not implemented and that `record_hash` is the value to
   attach if you want it in your own traces.
2. **"full reconstructability"** — replaced with "automatic event logging", which is what
   Article 12 actually requires. The stronger word was doing work the regulation does not.
3. **Auditor independence** — split into what openssl alone can do (the timestamp) and what it
   cannot (the Merkle proof).
4. **Sample CLI output** — replaced with verbatim current output, all ten checks.
5. **Zero dependencies** — "uses nothing but" → "requires nothing but", plus one sentence on
   the optional write-time check.

## Standing rule

A claim goes in the README only if something in this repo can be pointed at to support it, or
it is attributed to a source outside the repo. Anything else gets written weaker or left out.
Re-check this table whenever the README changes.
