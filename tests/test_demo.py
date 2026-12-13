import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO

from astrael.demo import run_demo


class DemoTests(unittest.TestCase):
    def test_demo_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = os.path.join(tmp, "demo-report.html")
            buffer = StringIO()
            with redirect_stdout(buffer), redirect_stderr(buffer):
                code = run_demo(output=output)
            if code != 0:
                print(buffer.getvalue())
            self.assertEqual(code, 0, buffer.getvalue())
            self.assertTrue(os.path.exists(output))
            with open(output, encoding="utf-8") as handle:
                html = handle.read()
            self.assertIn("Astrael", html)
            self.assertIn("Findings", html)


if __name__ == "__main__":
    unittest.main()