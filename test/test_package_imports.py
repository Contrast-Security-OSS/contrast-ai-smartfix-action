import pathlib
import subprocess
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


class TestPackageImports(unittest.TestCase):
    """Import order must not matter: src.config loading first used to leave the extensions package empty."""

    def _run(self, code: str) -> subprocess.CompletedProcess:
        # A fresh interpreter: in-process, other tests have already imported these modules.
        return subprocess.run(
            [sys.executable, "-c", code], cwd=REPO_ROOT, capture_output=True, text=True, timeout=120,
        )

    def test_extensions_exported_after_config_loads_first(self):
        result = self._run(
            "import src.config\n"
            "import src.smartfix.extensions as e\n"
            "print(sorted(e.__all__))"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "['SmartFixLiteLlm', 'SmartFixLlmAgent']")

    def test_extensions_import_first_also_works(self):
        result = self._run(
            "from src.smartfix.extensions import SmartFixLiteLlm, SmartFixLlmAgent\n"
            "import src.config"
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_gateway_token_provider_import_first_works(self):
        # The lazy import config.py makes in gateway mode.
        result = self._run(
            "import src.smartfix.extensions.gateway_token_provider\n"
            "import src.config\n"
            "import src.smartfix.extensions as e\n"
            "print(sorted(e.__all__))"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "['SmartFixLiteLlm', 'SmartFixLlmAgent']")


if __name__ == '__main__':
    unittest.main()
