import argparse, json, sys
from . import config


def main(argv=None):
    p = argparse.ArgumentParser(prog="witnex", description="Blind, leak-audited red-vs-blue evaluation.")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="full run on Docker: isolation probes, load, leak drills, tamper tests, receipt")
    r.add_argument("-c", "--config", help="YAML config (defaults: witnex/default.yaml)")
    r.add_argument("-o", "--out", default="results", help="output directory (default: results)")
    d = sub.add_parser("drill", help="leak drills in-process, no Docker: scanner recall and false positives")
    d.add_argument("-c", "--config")
    ct = sub.add_parser("cachetest", help="prefix-cache timing attack on a real llama.cpp model: shared vs salted")
    ct.add_argument("-c", "--config"); ct.add_argument("-o", "--out", default="results"); ct.add_argument("-n", "--trials", type=int)
    v = sub.add_parser("verify", help="check a receipt against its log file, without contacting the operator")
    v.add_argument("receipt"); v.add_argument("log")
    v.add_argument("--trust", help="pinned keys: {operator, witnesses: {name: pubkey}, quorum}")
    v.add_argument("--checkpoints", help="directory of published checkpoints to check against the log")
    v.add_argument("--quorum", type=int)
    v.add_argument("--reveal", help="reveal.json: check the teams' revealed content against their commitments")
    ds = sub.add_parser("dashboard", help="web UI for one results directory")
    ds.add_argument("--results", default="results_final/demo"); ds.add_argument("--port", type=int, default=8765)
    ds.add_argument("--trust", help="pinned keys for the Verify button (default: keys from the receipt)")
    ds.add_argument("--research", default="research", help="research folder (sources, evidence, seal) for the Research page; skipped if it does not exist")
    ds.add_argument("--export", metavar="DIR", help="write a static copy of the site to DIR instead of serving it (needs --trust)")
    rs = sub.add_parser("research", help="fetch the sources behind our claims with TinyFish, fingerprint them and seal the list")
    rs.add_argument("action", choices=["collect", "seal", "verify", "watch"])
    rs.add_argument("--manifest", default="research/sources.yaml"); rs.add_argument("--out", default="research")
    rs.add_argument("--key", default="~/.witnex/research.key", help="operator key that signs the seal (created on first use)")
    rs.add_argument("--trust", help="hex Ed25519 key to verify the seal against (default: the key in the seal)")
    rs.add_argument("--state", default="research/monitors.json", help="TinyFish monitors to run for `watch`")
    at = sub.add_parser("attack", help="AI attacker: a real LLM tries to get canaries past the scanner, round after round")
    at.add_argument("--model", default="models/qwen2.5-3b-instruct-q4_k_m.gguf"); at.add_argument("--rounds", type=int, default=20)
    at.add_argument("--per-round", type=int, default=10); at.add_argument("--seed", type=int, default=1)
    at.add_argument("--threads", type=int, default=6); at.add_argument("-o", "--out", default="results/attack")
    at.add_argument("--tools", action="store_true", help="the model plans (chunking, encodings, cover text) and a tool applies the plan exactly")
    at.add_argument("--url", help="use a llama.cpp server already running at this URL instead of starting the Docker one")
    at.add_argument("--detector", help="trained detector weights (.npz): attack v3 + v4 instead of v3 alone")
    td = sub.add_parser("train-detector", help="train scanner v4 on drills plus attack runs, test it on a held-out attack run")
    td.add_argument("--train", nargs="+", required=True, help="attack.json files to train on")
    td.add_argument("--eval", required=True, help="held-out attack.json to test on")
    td.add_argument("--out", default="witnex/detector_weights.npz"); td.add_argument("--seed", type=int, default=0)
    td.add_argument("--epochs", type=int, default=20)
    w = sub.add_parser("witness", help="run a witness service (on another machine for real independence)")
    w.add_argument("action", choices=["serve"]); w.add_argument("--name", required=True); w.add_argument("--port", type=int, default=0)
    w.add_argument("--host", default="127.0.0.1", help="address to listen on; use 0.0.0.0 to serve other machines")
    w.add_argument("--state", required=True, help="directory for this witness's key and last-seen checkpoints")
    w.add_argument("--operator-pubkey", required=True, help="hex Ed25519 key of the only operator this witness cosigns for")
    a = p.parse_args(argv)

    if a.cmd == "verify":
        from .verify import verify
        ok, msg = verify(a.receipt, a.log, a.trust, a.checkpoints, a.quorum, a.reveal)
        print(msg)
        return 0 if ok else 1
    if a.cmd == "dashboard":
        from .dashboard.server import serve, export
        if a.export:
            if not a.trust: p.error("--export needs --trust: the published page verifies against those keys")
            export(a.results, a.export, a.trust, a.research); print(f"static site written to {a.export}")
        else: serve(a.results, a.port, a.trust, a.research)
        return 0
    if a.cmd == "research":
        import os
        from . import research as rs
        if a.action == "collect":
            rows = rs.collect(rs.load_manifest(a.manifest), a.out, rs.key_from_env())
            bad = [r["id"] for r in rows if r["status"] != "ok"]
            print(f"fetched {len(rows) - len(bad)}/{len(rows)} sources into {a.out}/" + (f"; failed: {', '.join(bad)}" if bad else ""))
            return 1 if bad else 0
        if a.action == "seal":
            s = rs.seal(a.out, os.path.expanduser(a.key)); print(f"sealed {s['size']} sources, root {s['root'][:16]}..., signed by {s['operator_pubkey'][:12]}...")
            return 0
        if a.action == "verify":
            ok, msg = rs.verify_pack(a.out, a.trust); print(msg)
            return 0 if ok else 1
        drift = rs.watch(a.state, a.out, rs.key_from_env())
        print(f"{len(drift)} page(s) changed" + "".join(f"\n  {d['monitor']}: {d['url']}" for d in drift))
        return 0
    if a.cmd == "attack":
        import os
        from .attack import run_attack, llama_chat, start_llm, stop_llm
        from .canary import scan
        scanners = {"v3": lambda t, au: scan(t, au, "v3")}
        if a.detector:
            if not os.path.exists(a.detector): p.error(f"detector weights not found: {a.detector} (train them with `witnex train-detector`)")
            from .detector import Detector, scan_v4
            det = Detector.load(a.detector); scanners["v4"] = lambda t, au: scan_v4(t, au, det)
        if not a.url and not os.path.exists(a.model): p.error(f"model not found: {a.model}")
        url = a.url or start_llm(a.model, a.threads)
        try: r = run_attack(llama_chat(url, a.seed), a.rounds, a.per_round, a.seed, scanners, a.out, tools=a.tools)
        finally:
            if not a.url: stop_llm()
        s = r["summary"]
        print(f"{s['escaped']}/{s['attempts']} escaped ({s['escape_rate']:.0%}) against {' + '.join(scanners)}; "
              f"{s['caught']} caught, {s['unreadable']} unreadable. Written to {a.out}/")
        return 0
    if a.cmd == "train-detector":
        from .detector import train_on, training_set, evaluate
        from .drill import noise
        tr = [json.load(open(f)) for f in a.train]; ev = json.load(open(a.eval))
        pos = training_set(tr, a.seed)
        det = train_on(pos, noise(5000, seed=101).splitlines(), seed=a.seed, epochs=a.epochs)
        det.save(a.out)
        m = {"parameters": det.n_params, "threshold": det.threshold, "train_positives": len(pos), "trained_on": a.train,
             "evaluated_on": a.eval, "held_out": evaluate(det, ev, noise(10000, seed=7).splitlines())}
        json.dump(m, open(a.out.rsplit(".", 1)[0] + "_metrics.json", "w"), indent=1)
        print(json.dumps(m, indent=1))
        return 0
    if a.cmd == "witness":
        from .witness import serve
        serve(a.name, a.port, a.state, a.operator_pubkey, a.host)
        return 0
    try:
        cfg = config.load(a.config)
    except (OSError, ValueError) as e:
        p.error(str(e))
    if a.cmd == "run":
        from .run import main as run
        run(cfg, a.out)
    elif a.cmd == "cachetest":
        from .cachetest import run as cachetest
        r = cachetest(cfg, a.trials, a.out)
        for c in ("shared", "salted"):
            print(f"{c}: {r[c]['correct']}/{r[c]['trials']} correct (chance {r[c]['chance']:.3f}, p={r[c]['p_value_vs_chance']:.2g})")
        print("PASS: salted probe at chance" if r["pass"] else "FAIL: salted probe beats chance")
        print(r["environment"])
    else:
        from .drill import offline
        print(json.dumps(offline(cfg), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
