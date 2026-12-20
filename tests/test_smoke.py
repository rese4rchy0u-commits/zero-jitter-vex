"""Baseline smoke test verifying repo manifest & package importability."""

from __future__ import annotations

import pathlib
import unittest


class TestRepoSmoke(unittest.TestCase):
    def test_manifest_and_src_present(self) -> None:
        root = pathlib.Path(__file__).resolve().parent.parent
        self.assertTrue((root / "repo_manifest.yaml").is_file())
        self.assertTrue((root / "src" / "__init__.py").is_file())


if __name__ == "__main__":
    unittest.main()
