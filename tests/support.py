"""Build the example tenant once per test session.

The package no longer ships pre-built JSON, so the tests build their tenant the
same way an operator does: by running the collector over the sample exports.
That means every test in the suite depends on the collector working, which is
the intended pressure - a break in the real path can no longer hide behind a
fixture that skipped it.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from tokenledger import collect

_BUILT: Path | None = None


def sample_tenant() -> Path:
    global _BUILT
    if _BUILT is None:
        # Named "sample" because the sample-data banner keys off the folder name.
        target = Path(tempfile.mkdtemp(prefix="tokenledger-test-")) / "sample"
        rc = collect.main(["--sample", "--out", str(target)])
        if rc != 0:
            raise RuntimeError("could not build the sample tenant; run "
                               "python -m tokenledger.samplegen")
        _BUILT = target
    return _BUILT
