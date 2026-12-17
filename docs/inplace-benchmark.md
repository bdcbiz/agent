# Local app verification benchmark

From the agent repository root, run

```sh
PYTHONDONTWRITEBYTECODE=1 python3 tools/bench_inplace_verification.py --samples 3
```

The script generates a deterministic tar with 100 Python files and 4,000
JavaScript files across 100 synthetic packages. It exercises the same tree
parsing and comparison functions used by verification. Cold samples parse
both reference and live trees. Warm samples authenticate and decode a saved
reference manifest and parse the live tree. The script also checks that both
paths produce identical evidence and that a changed source is rejected.

The JSON reports elapsed wall-clock seconds and logical input bytes for each
sample. `tar_bytes` counts simulated Docker copy payloads, `manifest_bytes`
counts reads of the manifest and its key, and `hashed_bytes` counts file
content passed to SHA-256. Logical input bytes sum tar payloads and manifest
reads. These figures describe application-level inputs and do not measure
physical disk I/O. Initial manifest creation and synthetic data generation
are outside the timed samples. Docker, container startup and real filesystem
cache behavior are absent, so these timings should not be used as production
latency estimates.

The accompanying `../benchmark.json` records one local three-sample run.
Results vary with machine load and Python version.
