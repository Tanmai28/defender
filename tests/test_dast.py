"""The dynamic scan of the SOC itself (security/dast.py) as a test: every check must pass. It starts its own SOC on free ports."""

import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
import unittest.mock
from pathlib import Path

SCAN = Path(__file__).resolve().parent.parent / "security" / "dast.py"


class Dast(unittest.TestCase):
    def test_every_check_of_the_dynamic_scan_passes(self):
        spec = importlib.util.spec_from_file_location("dast", SCAN)
        dast = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(dast)
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "dast.json"
            with contextlib.redirect_stdout(io.StringIO()), unittest.mock.patch("sys.argv", ["dast.py", "--json", str(out)]):
                code = dast.main()
            results = json.loads(out.read_text(encoding="utf-8"))
        failed = [f"[{r['area']}] {r['check']}: {r['seen']}" for r in results if not r["ok"]]
        self.assertGreater(len(results), 120)
        self.assertEqual([], failed)
        self.assertEqual(0, code)


if __name__ == "__main__":
    unittest.main()
