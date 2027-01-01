# Remote witness test (2027-01-01)

One `witnex run` with its two witnesses on different machines:

| Witness | Where | Key (pinned in `trust.json`) |
|---|---|---|
| `witness-local` | the operator's Mac, `127.0.0.1:8801` | `898ecfd0…1cc69b` |
| `witness-vercel-bom1` | a Vercel Sandbox VM in Mumbai (bom1, Linux x86_64), reached over HTTPS at a public `*.vercel.run` URL | `57d35843…be3ab9` |

- **The VM ran** commit `7d8b478` of this repo, with `witnex witness serve --host 0.0.0.0 --port 8802`.
- **The VM's key** was read from its key file through the Vercel sandbox API, not from the witness's own HTTP endpoint, and then pinned in `trust.json`.
- **The config** is `config.yaml`. The run's output is in `run/`.

## Result

```
witnex verify run/receipt.json run/log.jsonl --trust trust.json --checkpoints run/checkpoints --reveal run/reveal.json
```

`verify.txt` has the output: 216 entries match the root `256ce424…`, the 2 witness cosignatures meet quorum 2, and the 4 published checkpoints are consistent with the log.

- **VM state:** after the run, the VM's own `state.json` held the same size (216) and root for this run's origin.
- **Negative check:** with a wrong key for the VM witness, verify fails with `witness quorum not met: 1/2`.
- **Split view:** the run's split-view tamper test was still refused (`split view at size 216`).

## What this does not show

- **Not an independent party.** The same person controlled both machines and both accounts. This shows that a witness on a separate machine works over a real network, not that the witnesses are independent parties.
- **No live URL.** The VM was stopped after the test, so its URL no longer answers. The receipt still verifies offline against `trust.json`.
- **One run only.**
