"""Exercise Unicode test output with a Windows-style redirected code page."""
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("go_test_runner", Path(__file__).with_name("run_go_tests.py"))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class Process:
    def __init__(self, lines, code=0):
        self.stdout = lines
        self.code = code
    def __enter__(self):
        return self
    def __exit__(self, *args):
        pass
    def wait(self):
        return self.code


class UnicodeOutputTest(unittest.TestCase):
    def test_redirected_windows_codepage_keeps_unicode_output(self):
        text = "=== RUN TestMount/отчёты\n"
        output = io.BytesIO()
        stream = io.TextIOWrapper(output, encoding="cp1252", errors="strict", newline="\n")
        lines = [json.dumps({"Action": "output", "Output": text}, ensure_ascii=False) + "\n"]
        try:
            with patch.object(runner.sys, "stdout", stream), patch.object(runner.subprocess, "Popen", return_value=Process(lines)):
                self.assertEqual(runner.main(), 0)
            stream.flush()
            self.assertEqual(output.getvalue().decode("utf-8"), text)
        finally:
            stream.close()

class FailureContextTest(unittest.TestCase):
    def test_interleaved_packages_keep_their_own_failure_context(self):
        events = [
            {"Action": "output", "Package": "pkg/a", "Output": "actual failure in A\n"},
            {"Action": "output", "Package": "pkg/b", "Output": "unrelated output from B\n"},
            {"Action": "fail", "Package": "pkg/a", "Test": "TestA"},
        ]
        output = io.BytesIO()
        stream = io.TextIOWrapper(output, encoding="utf-8", newline="\n")
        try:
            with patch.object(runner.sys, "stdout", stream), patch.object(runner.subprocess, "Popen", return_value=Process([json.dumps(e) + "\n" for e in events],code=1)):
                self.assertEqual(runner.main(), 1)
            stream.flush()
            annotations = [line for line in output.getvalue().decode("utf-8").splitlines() if line.startswith("::error")]
            self.assertEqual(len(annotations), 1)
            self.assertIn("actual failure in A", annotations[0])
            self.assertNotIn("unrelated output from B", annotations[0])
        finally:
            stream.close()


if __name__ == "__main__":
    unittest.main()
