"""Pinned actions and images, credential-free checkouts, and the vulnerability scan."""

from pathlib import Path
import re
import unittest

from test_full_trigger import job

ROOT = Path(__file__).resolve().parents[3]
WORKFLOWS = {path.name: path.read_text(encoding="utf-8")
             for path in (ROOT / ".github/workflows").glob("*.yml")}


class SupplyChainTests(unittest.TestCase):
    def test_every_external_action_is_pinned_to_a_commit(self):
        for name, text in WORKFLOWS.items():
            for use in re.findall(r"^\s*(?:- )?uses: (.+)$", text, re.M):
                if not use.startswith("./"):
                    self.assertRegex(use, r"^[\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$", name)

    def test_every_checkout_drops_the_token(self):
        for name, text in WORKFLOWS.items():
            self.assertEqual(text.count("uses: actions/checkout@"),
                             text.count("persist-credentials: false"), name)

    def test_container_images_are_pinned_by_digest(self):
        for name, text in WORKFLOWS.items():
            for image in re.findall(r"^\s*(?:image|container): (\S+)$", text, re.M):
                self.assertRegex(image, r"@sha256:[0-9a-f]{64}$", name)
        lab = (ROOT / "scripts/lab/run.py").read_text(encoding="utf-8")
        self.assertRegex(lab, r'image = "python:[\w.-]+@sha256:[0-9a-f]{64}"')

    def test_both_tiers_scan_every_release_platform_with_a_pinned_tool(self):
        for name in ("ci.yml", "feature.yml"):
            block = job(WORKFLOWS[name], "govulncheck")
            self.assertRegex(block, r"GOVULNCHECK_VERSION: v\d+\.\d+\.\d+\n")
            self.assertIn("govulncheck@${GOVULNCHECK_VERSION}", block)
            self.assertIn("for target in linux windows darwin; do", block)


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.release = WORKFLOWS["release.yml"]

    def test_later_jobs_use_the_commit_resolved_once(self):
        self.assertEqual(self.release.count("refs/tags/${{ inputs.tag }}"), 1)
        self.assertIn("source_ref: ${{ needs.validate.outputs.sha }}", job(self.release, "checks"))
        self.assertIn("ref: ${{ needs.validate.outputs.sha }}", job(self.release, "build"))
        publish = job(self.release, "publish")
        self.assertLess(publish.index('[[ "$current" != "$SOURCE_SHA" ]]'), publish.index("gh release create"))
        self.assertIn("--verify-tag", publish)

    def test_only_publication_jobs_hold_write_permissions(self):
        attest = job(self.release, "attest")
        self.assertIn("id-token: write", attest)
        self.assertIn("attestations: write", attest)
        for permission in ("id-token: write", "attestations: write", "contents: write"):
            self.assertEqual(self.release.count(permission), 1)
        self.assertIn("needs: [validate, bundle, attest]", job(self.release, "publish"))

    def test_release_build_restores_no_shared_cache(self):
        self.assertIn("cache: false", job(self.release, "build"))
        self.assertNotIn("cache: true", self.release)


if __name__ == "__main__":
    unittest.main()
