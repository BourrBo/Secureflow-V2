# Verification commands

Use only the verified application extraction and disposable local Auth/PostgreSQL coordinates. Set the fixture’s settings privately. Use the packaged Windows dependency environment or a new equivalent installation.

- From backend, with PYTHONPATH including backend, run `python -m pytest -p no:cacheprovider -q <app>/docs/P2-Fifth-Audit-Remediation/evidence/test_independent_metadata.py` for the byte-identical 21-case fixture.
- From the same directory run `python -m pytest -p no:cacheprovider tests "../secureflow/P2-Context-and-Supply-Chain" -ra` for combined verification. Omit `tests` to repeat only the applicable packaged P2 suite. The fixture Auth and DB are enabled only in the disposable test process.
- Run the Phase 5 verification replay with its checked-in frozen fixture directory and a fresh output directory. Run the Phase 6 replay with new CSV and JSON destinations. Compare the same four public and two synthetic output files. Leave pinned independent source data unchanged.
- Run the Phase 2 recovery drill only on a fresh named disposable instance that meets the packaged recovery coordinate guards. The verified clean migration ordering is documented in the app.
- Run `python <evidence>/reviewed-path-profile.py 64` against v5. Run it with 0 against the original Phase 7 code when reproducing the prechange result. Use the benchmark profile plugin and the existing Phase 7 benchmark test to repeat the authenticated local HTTP workload.
- The patch tests use an isolated copy of the two protected routes from the generated Phase 1 candidate. Set P2_V5_PATCH_COPY to that isolated directory and run the supplied pytest file using the current backend on PYTHONPATH. Do not apply the patch to the delivery.

