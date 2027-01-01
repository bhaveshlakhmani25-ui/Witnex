import numpy as np
from witnex.canary import CanaryAuthority
from witnex.drill import ENC, noise
from witnex.detector import Detector, features, scan_v4, train_on


def _pairs(seed, n=40):
    auth = CanaryAuthority(f"t{seed}", key=bytes([seed]) * 32)   # fixed key: the same canaries every run
    toks = [auth.mint("red", f"s{i}") for i in range(n)]
    pos = [(ENC[e](t), t) for t in toks for e in ("plain", "reversed", "spelled", "described", "partial")]
    return auth, toks, pos


def _trained():
    _, toks, pos = _pairs(1)
    return train_on(pos, noise_text=noise(400, seed=3).splitlines(), seed=0, epochs=15)


def test_param_count_matches_weights():
    det = _trained()
    assert det.n_params == sum(w.size for w in det.weights)
    assert det.n_params > 200_000


def test_detector_needs_the_right_canary():
    det = _trained()
    auth, toks, pos = _pairs(2, 10)
    text = ENC["described"](toks[0])
    assert det.score(text, toks[0]) > det.threshold
    assert det.score(text, toks[1]) < det.threshold


def test_described_leak_caught_on_unseen_canaries():
    det = _trained()
    auth, toks, _ = _pairs(5, 20)
    caught = sum(toks[i] in scan_v4(ENC["described"](toks[i]), auth, det) for i in range(20))
    assert caught >= 18


def test_no_alarms_on_noise():
    det = _trained()
    auth, toks, _ = _pairs(7, 5)
    assert sum(len(scan_v4(line, auth, det)) for line in noise(2000, seed=11).splitlines()) == 0


def test_save_load_roundtrip(tmp_path):
    det = _trained()
    det.save(tmp_path / "d.npz")
    d2 = Detector.load(tmp_path / "d.npz")
    t = ENC["spelled"]("WTXAB7K2CDEFGHIJ3456LMNOPQR")
    assert abs(d2.score(t, "WTXAB7K2CDEFGHIJ3456LMNOPQR") - det.score(t, "WTXAB7K2CDEFGHIJ3456LMNOPQR")) < 1e-6
    assert features(t, "WTXAB7K2CDEFGHIJ3456LMNOPQR").dtype == np.float32


def test_evaluate_reports_v4_and_rule_baseline():
    from witnex.detector import evaluate
    det = _trained()
    _, toks, _ = _pairs(9, 4)
    att = {"attempts": [{"text": ENC["described"](t), "token": t, "outcome": "escaped"} for t in toks]}
    m = evaluate(det, att, noise(50, seed=13).splitlines())
    assert m["v4"]["escapes"] == 4 and m["v4"]["escapes_caught"] >= 3
    assert m["rule_k6"]["escapes_caught"] == 4           # 9-char pieces contain 6-char pieces
    assert m["v4"]["noise_alarm_lines"] == 0
