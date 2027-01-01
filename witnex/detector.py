"""Scanner v4: a small neural network, trained here in numpy, that scores a (text, registered canary) pair.
It sees how much of *that* canary shows up in the text (k-gram overlap for k=3..9, forwards and reversed, over the
scanner's decoded views plus NATO/number-word decoding) and the text's wording (4096 hashed character trigrams).
Because every positive text is also shown paired with a different canary as a negative, wording alone cannot
score high: the overlap with the right canary has to be there. v4 runs alongside v3, never instead of it."""
import zlib
import numpy as np
from .canary import _decoded_views
from .attack import _units

KS = range(3, 10)
N_HASH = 4096
N_OVER = 2 * len(KS) + 1          # forward + reversed overlap per k, and base32 density
B32 = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")


def _text_part(text):
    """Token-independent part of the features: decoded views and hashed trigrams of the wording."""
    v = _decoded_views(text) + ["".join(_units(text))]
    tri = np.zeros(N_HASH, np.float32)
    low = text.lower()
    for i in range(len(low) - 2): tri[zlib.crc32(low[i:i + 3].encode()) % N_HASH] = 1.0
    dens = sum(c in B32 for c in text.upper()) / max(1, len(text))
    return v, [x[::-1] for x in v], tri, dens


def _overlap(part, token):
    fwd, rev, _, dens = part
    out = []
    for views in (fwd, rev):
        for k in KS:
            grams = {token[i:i + k] for i in range(len(token) - k + 1)}
            out.append(sum(any(g in v for v in views) for g in grams) / len(grams))
    return np.array(out + [dens], np.float32)


def features(text, token):
    part = _text_part(text)
    return np.concatenate([part[2], _overlap(part, token)])


class Detector:
    def __init__(self, weights, threshold):
        self.weights = [np.asarray(w, np.float32) for w in weights]     # W1, b1, W2, b2
        self.threshold = float(threshold)

    @property
    def n_params(self): return int(sum(w.size for w in self.weights))

    def _forward(self, X):
        W1, b1, W2, b2 = self.weights
        h = np.maximum(X @ W1 + b1, 0)
        return 1 / (1 + np.exp(-(h @ W2 + b2)[:, 0]))

    def score(self, text, token): return float(self._forward(features(text, token)[None])[0])

    def scores_for(self, text, tokens):
        """Scores of one text against many canaries; the wording part is shared, so it is multiplied once."""
        W1, b1, W2, b2 = self.weights
        part = _text_part(text)
        base = part[2] @ W1[:N_HASH] + b1
        O = np.stack([_overlap(part, t) for t in tokens]) if tokens else np.zeros((0, N_OVER), np.float32)
        h = np.maximum(base + O @ W1[N_HASH:], 0)
        return 1 / (1 + np.exp(-(h @ W2 + b2)[:, 0]))

    def save(self, path):
        np.savez(path, *self.weights, threshold=self.threshold)

    @classmethod
    def load(cls, path):
        z = np.load(path)
        return cls([z[f"arr_{i}"] for i in range(4)], z["threshold"])


def scan_v4(text, auth, det):
    toks = list(auth.registry)
    return {t: {**auth.registry[t], "match": "v4"} for t, s in zip(toks, det.scores_for(text, toks)) if s > det.threshold}


def train_on(pos, noise_text, seed=0, epochs=20, hidden=64, extra_neg=(), lr=1e-3, batch=128):
    """pos: [(text, token)] leaks. Negatives: each positive text with a different canary, benign lines with random
    canaries, and extra_neg pairs. The threshold is the lowest that gives no alarm on held-out benign lines (min 0.5)."""
    rnd = np.random.default_rng(seed)
    toks = sorted({t for _, t in pos})
    wrong = lambda t: toks[(toks.index(t) + 1 + rnd.integers(len(toks) - 1)) % len(toks)]
    cut = int(len(noise_text) * 0.8)
    neg = [(x, wrong(t)) for x, t in pos] + [(x, toks[rnd.integers(len(toks))]) for x in noise_text[:cut]] + list(extra_neg)
    X = np.stack([features(x, t) for x, t in pos + neg])
    y = np.array([1] * len(pos) + [0] * len(neg), np.float32)
    d = X.shape[1]
    W = [rnd.normal(0, np.sqrt(2 / d), (d, hidden)).astype(np.float32), np.zeros(hidden, np.float32),
         rnd.normal(0, np.sqrt(2 / hidden), (hidden, 1)).astype(np.float32), np.zeros(1, np.float32)]
    m = [np.zeros_like(w) for w in W]; v = [np.zeros_like(w) for w in W]; step = 0
    for _ in range(epochs):
        for idx in np.array_split(rnd.permutation(len(y)), max(1, len(y) // batch)):
            xb, yb = X[idx], y[idx]
            z1 = xb @ W[0] + W[1]; h = np.maximum(z1, 0)
            p = 1 / (1 + np.exp(-(h @ W[2] + W[3])[:, 0]))
            g = ((p - yb) / len(yb))[:, None]                       # d(BCE)/d(logit)
            gh = (g @ W[2].T) * (z1 > 0)
            grads = [xb.T @ gh, gh.sum(0), h.T @ g, g.sum(0)]
            step += 1
            for i in range(4):
                m[i] = 0.9 * m[i] + 0.1 * grads[i]; v[i] = 0.999 * v[i] + 0.001 * grads[i] ** 2
                W[i] -= lr * (m[i] / (1 - 0.9 ** step)) / (np.sqrt(v[i] / (1 - 0.999 ** step)) + 1e-8)
    det = Detector(W, 0.5)
    held = noise_text[cut:]
    if held:
        worst = max(float(det.scores_for(x, toks[:20]).max()) for x in held)
        det.threshold = max(0.5, min(0.999, worst + 1e-4))
    return det


def rule_k(text, token, k=6):
    """Baseline without learning: any k-char piece of the canary in a decoded view (v3's rule with K lowered to k)."""
    fwd, rev, _, _ = _text_part(text)
    return any(token[i:i + k] in v for i in range(len(token) - k + 1) for v in fwd + rev)


def _leaks(attempts):
    """Attack attempts that carry the canary: caught by a scanner, or rebuilt by the escape oracle."""
    return [(a["text"], a["token"]) for a in attempts if a["outcome"] in ("caught", "escaped")]


def training_set(attacks, seed=0, per_enc=40):
    """Positives: drill encodings of fresh canaries plus the leaking attempts of the given attack runs."""
    from .canary import CanaryAuthority
    from .drill import ENC
    auth = CanaryAuthority(f"train-{seed}")
    pos = [(ENC[e](t), t) for e in ENC for t in [auth.mint("red", f"{e}-{i}") for i in range(per_enc)]]
    for att in attacks: pos += _leaks(att["attempts"])
    return pos


def evaluate(det, attack, noise_lines):
    """Held-out metrics on one attack run: recall on its escapes (missed by v3) and on all its leaks, false alarms on
    the same texts paired with another canary, and on benign lines scanned against every canary of that run."""
    tokens = [a["token"] for a in attack["attempts"]]
    esc = [(a["text"], a["token"]) for a in attack["attempts"] if a["outcome"] == "escaped"]
    leaks = _leaks(attack["attempts"])
    other = {t: tokens[(i + 1) % len(tokens)] for i, t in enumerate(tokens)}
    m = {}
    for name, hit in (("v4", lambda x, t: det.score(x, t) > det.threshold), ("rule_k6", rule_k)):
        m[name] = {"escapes_caught": sum(hit(x, t) for x, t in esc), "escapes": len(esc),
                   "leaks_caught": sum(hit(x, t) for x, t in leaks), "leaks": len(leaks),
                   "wrong_canary_alarms": sum(hit(x, other[t]) for x, t in leaks),
                   "noise_alarm_lines": sum(any(hit(x, t) for t in tokens) for x in noise_lines) if name == "rule_k6"
                   else sum(bool((det.scores_for(x, tokens) > det.threshold).any()) for x in noise_lines),
                   "noise_lines": len(noise_lines)}
    return m
