# Offline operation evidence

The replay installs a Python audit hook that fails the run if any socket operation is attempted. It uses a fixed UTC anchor, explicit expected classifications, canonical evidence inputs and a stable output order. Every case is evaluated again with reversed record order. The CSV and JSON summary are compared against the archived bytes during fresh extraction.

From the integrated application's `backend` folder, with the existing backend dependencies installed in a disposable environment, run the following. Keep the results in a separate directory.

```powershell
$env:PYTHONPATH = (Get-Location).Path
$phase = '../secureflow/P2-Context-and-Supply-Chain/Phase-6 (Supply Chain Intelligence)'
python "$phase/verification/replay_signals.py" ./phase6-corpus.csv ./phase6-summary.json
```

The checked-in synthetic fixture has SHA-256 `acbf6ba9dd5b18f73b9d1897b55364c3ebd59ba19994cdd5c0bccd4608fd59c5`. Use the separate local Auth and PostgreSQL tests to verify route authorization. Their loopback connections are outside the network-blocked replay. P4 owns air-gapped platform deployment and approved acquisition.

[Replay results](PHASE_6_VERIFICATION_CORPUS.csv) · [Replay program](verification/replay_signals.py)
