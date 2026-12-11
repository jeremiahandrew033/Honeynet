"""Supply-chain policy regression tests."""
import unittest
from pathlib import Path
import re

from scripts.verify_python_sbom import verify_and_enrich

ROOT = Path(__file__).resolve().parents[1]


class TestSupplyChainPolicy(unittest.TestCase):
    def test_sbom_canonical_purl_preserves_bom_ref(self):
        bom = {"bomFormat": "CycloneDX", "components": [
            {"name": "Example_Pkg", "version": "1.2.3", "bom-ref": "original"}]}
        result = verify_and_enrich("example-pkg==1.2.3", "Example_Pkg==1.2.3", bom)
        self.assertEqual(result["components"][0]["purl"], "pkg:pypi/example-pkg@1.2.3")
        self.assertEqual(result["components"][0]["bom-ref"], "original")

    def test_resolved_drift_rejected(self):
        with self.assertRaises(ValueError):
            verify_and_enrich("a==1", "a==2", {"bomFormat": "CycloneDX"})

    def test_missing_or_duplicate_components_rejected(self):
        for components in ([], [{"name": "a", "version": "1"}]*2):
            with self.subTest(components=components), self.assertRaises(ValueError):
                verify_and_enrich("a==1", "a==1", {"bomFormat": "CycloneDX", "components": components})

    def test_workflow_actions_are_sha_pinned(self):
        for path in (ROOT / ".github/workflows").glob("*.yml"):
            for action in re.findall(r"^\s*(?:-\s*)?uses:\s*(\S+)", path.read_text(), re.M):
                if not action.startswith("./"):
                    self.assertRegex(action, r"@[0-9a-f]{40}$")

    def test_application_base_images_are_digest_pinned(self):
        for path in ("Dockerfile", "frontend/Dockerfile", "frontend/Dockerfile.public"):
            images = re.findall(r"^FROM\s+(\S+)", (ROOT / path).read_text(), re.M)
            self.assertTrue(images)
            for image in images:
                self.assertRegex(image, r"@sha256:[0-9a-f]{64}$")
