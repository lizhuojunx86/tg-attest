# eIDAS qualified status: recorded at stamping time, not looked up at verification time

What separates a non-qualified timestamp from a qualified one is not technology. It is the burden of proof.

- **eIDAS Article 41(1)**: an electronic time stamp shall not be denied legal effect and admissibility as evidence solely because it is in electronic form or is not qualified. It can be used as evidence.
- **eIDAS Article 41(2)**: only a qualified electronic time stamp enjoys the **presumption** of the accuracy of the date and time it indicates and of the integrity of the data it is bound to. The burden of proof therefore shifts to whoever challenges it.

With a non-qualified TSA, the burden of proof is on you. With a qualified one, it is on the other side. That is the whole difference, and the only reason this feature exists.

## Why it has to be recorded at stamping time

Qualified status changes. It can be suspended or withdrawn, and every time a TSP rotates its signing key, the trusted list gains a new entry with its own independent status history.

So the question "is this timestamp qualified?" **gets different answers at different times**, and only one of them is right: the answer at the moment of stamping. If you check the trusted list three years later, when a dispute comes up, you get the status as of three years later. That answers a different question.

This is the reason the whole library exists (record the state of the evidence at decision time, not merely that it was looked up), showing up unchanged in its own trust root.

## How to use it

The qualified-status check needs a trusted list snapshot. The snapshot is built offline; the lookup itself has zero dependencies.

```console
$ pip install tg-attest[eutl]
$ python -m tg_attest.eutl_build -o eutl_snapshot.json
```

The build downloads the LOTL, verifies its signature against the certificates published in the Official Journal, downloads each Member State's list, verifies each against the certificates the LOTL registers for that Member State, extracts every `TSA/QTST` entry with its full status history, and writes one plain JSON file. About 26 MB downloaded, around two minutes, about 2 MB written.

The write path reads only that JSON:

```python
from tg_attest import AnchorQueue, Snapshot

q = AnchorQueue(("http://your-qtsp/tsa",), eutl=Snapshot.load("eutl_snapshot.json"))
q.enqueue(epoch.epoch_id, epoch.epoch_hash())
a = q.flush()

a.tsa_qualified        # True / False / None
a.eutl_ref             # "BE:81:0001": country:list index:entry index
a.qualified_checked_at
a.qualified_reason     # why this result
```

**The check itself makes no network request.** It is one index lookup and one time-interval comparison, which is fine on a production decision hot path. Treating "fetch and verify the trusted lists" and "was this public key qualified at that time?" as one operation is the easiest architectural mistake to make with this feature.

Pass the anchor when exporting a disclosure bundle, and the declaration is written into the bundle:

```python
export_bundle(ledger, seq, "d.json", anchor=a)
```

An auditor rechecks it with a snapshot they built themselves, not one you supplied:

```console
$ python -m tg_attest.cli d.json --ca ca.pem --eutl their_own_snapshot.json
```

## Three values; don't test for truthiness

| Value | Meaning |
|---|---|
| `True` | Checked: at stamping time the service was on the trusted list with status `granted` |
| `False` | Checked: not qualified (not on the list, status not `granted`, or before the eIDAS date of application) |
| `None` | **Not checked**: no snapshot, dependencies not installed, or that Member State's list was unavailable at build time |

The difference between `None` and `False` is the point of this design. Recording "could not check" as "not qualified" turns a network failure into a legal conclusion, written into an immutable record. Recording "genuinely not on the list" as "not checked" throws away a fact that could have been established.

Ireland was unreachable in a real build on 2026-08-16 (incomplete TLS chain). This is not hypothetical.

## Decision procedure

This implements ETSI TS 119 615 V1.3.1 clauses 4.6 and 4.7. Every step traces to a requirement:

| Step | Requirement | What it does |
|---|---|---|
| 1 | PRO-4.6.4-01 | Time of evaluation before `2016-06-30T22:00:00Z` → not qualified |
| 2 | PRO-4.6.4-02 | Select the Member State list from the `C=` of the certificate subject (`GB→UK`, `GR→EL`) |
| 3 | 5.5.1.1(d) | Match only `…/Svctype/TSA/QTST`; exclude every other TSA type |
| 4 | 5.5.3 | Path length 0: same public key and same subject name |
| 5 | NOTE 1 | Path length 1: the list registers the issuing CA, and the token certificate was issued by it |
| 6 | PRO-4.3.4-03(b) | Take the latest status whose start time ≤ the time of evaluation |
| 7 | PRO-4.6.4-08 | Certificate `O=` must match the TSP name (any language variant); otherwise indeterminate |
| 8 | PRO-4.6.4-09 | Status `granted` → qualified |

Step 1 is not a conservative choice. Under Directive 1999/93/EC there were qualified *certificates*, but no such thing as a qualified time stamp. TS 119 612 Annex J(c) says every `QTST` entry was rewritten to `withdrawn` on 2016-07-01; getting to `granted` required a new conformity assessment. (`CA/QC` entries migrated the other way, to `granted`. This is the easiest one to mix up.)

Step 5 is not a detail. All 29 `granted` QTST entries in the Italian trusted list register CA certificates; not one is an end-entity time-stamping certificate. An implementation that only matches directly misses 100% of Italy.

## Trust roots

Two levels. Skipping either one means nothing was verified.

1. The **LOTL** signing certificate must be one of the 6 certificates published in **OJ C/2026/1944** (2026-04-15, which expressly replaces OJ C 276, 16.8.2019). This library pins only those 6 SHA-256 digests. The certificates themselves come from the LOTL's own self-pointer and are compared against the digests one by one.
2. Each **Member State list** signing certificate must be one of the certificates the LOTL registers for that Member State.

Pinning digests rather than certificates keeps the trust root small enough to check by eye: 6 lines of hex that anyone can compare against the Official Journal.

The signature format is enveloped XAdES. Signature operations are left to `cryptography` (including RSASSA-PSS, which Germany uses), exclusive c14n to `lxml`. This library only enforces the reference and transform shape required by point 3 of the Annex to Commission Implementing Decision (EU) 2025/2164: the `URI=""` Reference has exactly one Transforms element, with exactly two Transform elements, in the order enveloped-signature then exc-c14n. **That shape requirement is not a formality.** Allow an arbitrary transform chain and an attacker can build a signature that covers only a subset of the document. The digest still matches, and the excluded part can be changed at will.

## Binding the verdict into the hash chain

The verdict is written into the hashed content of the **next** epoch, so the next anchoring's timestamp protects it.

```python
led.seal_epoch()                  # epoch N
a = queue.flush()                 # anchor N; the verdict is made here
led.attach_anchor(a)              # write back the token and queue the verdict
led.unbound_anchor_count()        # 1: verdict made, not yet covered by a hash

led.append(...); led.seal_epoch() # epoch N+1; the verdict goes into its hashed content
led.unbound_anchor_count()        # 0
queue.flush()                     # anchor N+1; the verdict is now covered by a timestamp
```

Besides the verdict itself, `AnchorAttestation` pins `anchored_hash` (the `epoch_hash`
that was stamped), `token_sha256` (the token the verdict is about) and
`eutl_snapshot_sha256` (the snapshot the verdict is based on). `epoch_id` alone is not
enough: the verdict says "the issuer of that token was qualified at the time", and without
naming the token, the same claim could be made again about a different one.
`Ledger.verify()` checks these fields against the chain and reports any mismatch.
Otherwise the hash would only protect a piece of free text from being changed, without
showing that it is about this chain.

Include the binding epoch when exporting, so an auditor can verify it themselves:

```python
export_bundle(led, seq, "d.json", anchor=a, include_binding=True)
```

It is off by default. Each extra token adds a few KB, and most disclosures only need "this
record existed at the time". Passing `include_binding=True` before any epoch covers the
verdict raises an error, rather than quietly exporting a bundle that looks protected and
is not.

`verify_bundle` checks the binding, but the result goes into `attestations` and **not**
into `BUNDLE_REQUIRED_CHECKS`. Whether a TSA is qualified is a legal classification; it
should not decide whether a disclosure bundle is technically valid. A bundle stamped by a
non-qualified TSA is fully valid; the burden of proof simply stays with the party that
issued it.

**Backward compatibility**: when there is no verdict, the key is absent from the hashed
dictionary altogether. Disclosure bundles from 0.1.0, which lack this key, hash exactly as
before and still verify. In the other direction, deleting a verdict that **was** there is
detected: the hash at stamping time included it, the hash recomputed without it does not,
and the two differ.

## What this feature does not defend against

Each of these is a real gap, not a disclaimer.

**Qualified status is unprotected by default, unless you bind it into the chain.** The verdict cannot go into the `epoch_hash` it is about. Qualified status can only be worked out once the token (which carries the TSA signing certificate) is back, and `epoch_hash` is the **input that gets stamped**; writing to it afterwards would invalidate the timestamp just received. This is the same constraint that forces `tsa_token` out of the hash, and this project has already been caught by it once.

The fix is to move it one step later: `Ledger.attach_anchor()` queues the verdict, and the next `seal_epoch()` writes it into the hashed content of the **next** epoch, so it is covered by the next anchoring's timestamp. See [Binding the verdict into the hash chain](#binding-the-verdict-into-the-hash-chain) above.

**The verdict from the most recent anchoring is always unbound.** This is inherent in the structure, in the same way that the latest records are not sealed yet. `Ledger.unbound_anchor_count()` reports it; to bring it to zero, seal and anchor one more epoch.

**There is no official historical archive of the trusted lists.** Only the LOTL has pivot archives; Member State lists do not. A list downloaded today answers today's question. So when an auditor recomputes with today's snapshot and gets a different result from the bundle's declaration, either the status changed in the meantime or the declaration is false, and **the tool cannot tell which**. If you need reproducibility, archive the signed list XML together with the verdict at stamping time. The snapshot records each list's SHA-256 and sequence number so that this can be reconciled.

**The double evaluation the specification requires is done only once.** TS 119 615 PRO-4.7.4-06 requires evaluating at `genTime` and at the validation reference time, with `PROCESS_FAILED` if they disagree. At write time the two are milliseconds apart and always agree. Differences appear later, and that is exactly why this field exists: evaluating later means evaluating against the list as it is then. This is a deliberate deviation from the specification, stated here rather than hidden in the code.

**A certificate with no `C=` falls back to scanning all lists**, and `qualified_reason` says so. Following PRO-4.6.4-02 strictly would rule a badly named certificate "not qualified". This is also a deliberate deviation.

**Path lengths of 2 or more are not attempted.** They end up as "no match", which means not qualified. Better to under-report qualified status than to over-report it.

**Revocation status is not checked.** This feature answers "was this service on the trusted list at the time?", not "was this certificate revoked at the time?". The latter belongs to the certificate chain validation in `verify_token`, and that layer does not check CRL or OCSP either. See [threat-model.md](threat-model.md).

## A real trap: QTSP ≠ qualified time stamp

Actalis is an Italian QTSP. Its free public endpoint, `timestamp.actalis.it`, signs with `Actalis Time Stamping CA G1`, a non-qualified CA that is **not** on the trusted list. Actalis's qualified entries in the trusted list are two other CAs (`Actalis TSA 1 EIDAS` and `Actalis EU Qualified TimeStamp CA G1`), used by the paid service.

This library returns `False` for it, and that is correct.

Of the free public endpoints tested (FreeTSA, DigiCert, Sectigo, GlobalSign, Certum, SSL.com, Entrust, Apple, Actalis), **none is qualified**. Qualified time stamps are a paid service; there is no free one. When choosing a QTSP, don't ask whether the company is a QTSP. Ask **whether the certificate your endpoint signs with is on the trusted list**. That is the question this feature answers for you.

## Data volume (measured 2026-08-16)

LOTL sequence number 390. 30 Member State lists verified. 1624 `TSA/QTST` entries, of which 1023 currently have status `granted`. Czechia alone has 414, Germany 65, Italy 29. Ireland was unreachable.

---

Li Zhuojun
