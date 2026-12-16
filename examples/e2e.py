"""端到端演示：决策 → 封存 → 外部锚定 → 篡改检测 → 选择性披露。

    python examples/e2e.py [输出目录]

会真实调用 TSA，需要联网。默认写到临时目录，传一个路径就写到那里。
需要验证路径的依赖：pip install -e ".[tsa]"
"""

from __future__ import annotations

import json
import sys
import tempfile
from dataclasses import asdict
from pathlib import Path

from tg_attest import (
    AnchorQueue,
    DecisionRecord,
    EvidenceRef,
    GateVerdict,
    Ledger,
    export_bundle,
)
from tg_attest.record import hash_obj

ROWS = [("AAPL", "1.5300", "BUY"), ("MSFT", "2.9400", "BUY"), ("NVDA", "0.8100", "HOLD")]


def build_ledger() -> Ledger:
    led = Ledger()
    for tic, eps, act in ROWS:
        led.append(
            actor={"type": "agent", "id": "alpha-v2/pead"},
            model={"provider": "anthropic", "id": "claude-opus-5",
                   "version": "2026-06", "params_hash": "cfg-a1b2"},
            inputs={"question": f"{tic} post-earnings position decision"},
            output={"action": act, "size_bps": 40},
            evidence=[EvidenceRef.of(
                f"fmp:earnings:{tic}:FY2026Q1",
                {"epsActual": eps},
                as_of="2026-05-02T20:00:00+00:00",   # 值在数据源中的有效时点
            )],
            gates=[GateVerdict("evidence_gate", "pass", {"lookahead_violations": 0})],
            labels={"ticker": tic},
            # 声明严格档案：证据和闸门缺任何一个，append 直接抛异常。
            # 示例应当展示要求最高的用法，不是最省事的用法。
            profile="eu-ai-act",
        )
    return led


def main(outdir: Path) -> int:
    # --- 1. 写入决策 -------------------------------------------------------
    print("[1] Write decisions")
    led = build_ledger()
    for r in led._records:
        print(f"  seq={r.seq} {r.labels['ticker']:5} "
              f"profile={r.profile} record_hash={r.record_hash[:12]}…")

    # 少传证据会被当场拒绝，而不是写进去一条哈希完美但内容为空的记录
    from tg_attest.record import ProfileViolation
    try:
        led.append(actor={"type": "agent", "id": "alpha-v2/pead"},
                   model={"provider": "anthropic", "id": "claude-opus-5",
                          "version": "2026-06", "params_hash": "cfg-a1b2"},
                   inputs={"question": "forgot to pass evidence"}, output={"action": "BUY"},
                   profile="eu-ai-act")
    except ProfileViolation as e:
        print(f"  ✗ missing evidence rejected: {e}")
        print("    Without this step you would get an empty record with a perfect hash, chain and timestamp.")

    # --- 2. 封存 + 外部锚定 ------------------------------------------------
    print("\n[2] Seal the epoch and anchor it with a TSA")
    seal = led.seal_epoch()
    print(f"  merkle_root = {seal.merkle_root[:24]}…")
    print(f"  epoch_hash  = {seal.epoch_hash()[:24]}…  <- this is what goes to the TSA")

    queue = AnchorQueue()
    queue.enqueue(seal.epoch_id, seal.epoch_hash())
    anchor = queue.flush(timeout=15)

    if anchor and anchor.ok:
        tsr = outdir / "epoch_000.tsr"
        anchor.write_token(str(tsr))
        # 回写 token。用 attach_anchor 而不是直接动 _epochs：它同时把这次锚定的
        # eIDAS 合格判定排队，交给下一个 seal_epoch 写进下一个 epoch 的被哈希体
        # （issue #3）。epoch_hash 排除 tsa_token，所以这一步不会改变刚被签名的哈希——
        # 若不排除，这里就会当场作废掉刚取回的时间戳。
        led.attach_anchor(anchor)
        assert led._epochs[0].epoch_hash() == seal.epoch_hash()

        print(f"  issued by {anchor.tsa_url}, {len(anchor.token_bytes())} bytes -> {tsr.name}")
        print("  An auditor can run this directly (no tg-attest install needed):")
        print(f"    openssl ts -reply -in {tsr.name} -token_in -text")
    else:
        print(f"  anchoring failed; left in the queue for the next round: {anchor.error if anchor else 'no tsa'}")
        print("  An unavailable TSA does not block the decision path. This degradation is deliberate.")

    # --- 3. 选择性披露 -----------------------------------------------------
    print("\n[3] Disclose only seq=0, without exposing the other two")
    bundle = led.disclose(0)
    print(f"  bundle size = {len(json.dumps(bundle, default=str))} bytes, "
          f"proof path {len(bundle['proof'])} levels")
    print(f"  independent third-party check = {Ledger.verify_disclosure(bundle)}")
    blob = json.dumps(bundle, default=str)
    assert "MSFT" not in blob and "NVDA" not in blob
    print("  Neither the content nor the hashes of the other two decisions appear in it.")

    # --- 4. 篡改检测 -------------------------------------------------------
    print("\n[4] Change NVDA from HOLD to BUY, and recompute record_hash too")
    bad = asdict(led._records[2])
    ev, gt = led._records[2].evidence, led._records[2].gates
    bad["output_hash"] = hash_obj({"action": "BUY", "size_bps": 40})
    bad["record_hash"] = ""
    tmp = DecisionRecord(**{**bad, "evidence": ev, "gates": gt})
    led._records[2] = DecisionRecord(**{**bad, "evidence": ev, "gates": gt,
                                        "record_hash": tmp.compute_hash()})
    for p in led.verify():
        print("  ✗", p)
    print("  Note: this is the last record, so nothing follows it and the forward chain is intact.")
    print("  Its own hash check is bypassed too. Only the sealed Merkle root catches it,")
    print("  and the TSA has signed that root, so the tamperer cannot rebuild it. That is what anchoring buys.")

    # --- 5. 导出披露包 -----------------------------------------------------
    print("\n[5] Export a self-contained disclosure bundle for independent verification")
    if not (anchor and anchor.ok):
        print("  Skipped: no timestamp this round.")
        return 1

    led2 = build_ledger()          # 干净的一份，上面那份已被篡改
    s2 = led2.seal_epoch()
    q2 = AnchorQueue()
    q2.enqueue(s2.epoch_id, s2.epoch_hash())
    a2 = q2.flush(timeout=15)
    if not (a2 and a2.ok):
        print(f"  anchoring failed: {a2.error if a2 else 'no tsa'}")
        return 1

    led2.attach_anchor(a2)
    path = outdir / "decision_0000.json"
    export_bundle(led2, 0, str(path))
    print(f"  {path}: {path.stat().st_size} bytes, self-contained")
    print("  The bundle contains no CA certificate: the verifier must obtain the trust root independently.")
    print("  The auditor runs:")
    print(f"    python -m tg_attest.cli {path.name} --ca <trust root you obtained yourself>")
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 1:
        d = Path(sys.argv[1])
        d.mkdir(parents=True, exist_ok=True)
        sys.exit(main(d))
    with tempfile.TemporaryDirectory() as tmp:
        print(f"(output directory {tmp}; pass a path argument to use another)\n")
        sys.exit(main(Path(tmp)))
