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
        validate = job(self.release, "validate")
        self.assertIn("ref: ${{ github.sha }}", validate)
        self.assertIn('"$GITHUB_REF" != "refs/tags/$TAG"', validate)
        self.assertIn("source_ref: ${{ needs.validate.outputs.sha }}", job(self.release, "checks"))
        for name in ("build", "bundle", "install"):
            self.assertIn("ref: ${{ needs.validate.outputs.sha }}", job(self.release, name))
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

    def test_nothing_is_published_before_it_was_installed_everywhere(self):
        install = job(self.release, "install")
        for runner in ("ubuntu-24.04", "ubuntu-24.04-arm", "macos-15-intel", "macos-15", "windows-2025", "windows-11-arm"):
            self.assertRegex(install, r"os: \[.*\b" + re.escape(runner) + r"[,\]]")
        self.assertIn("needs: [bundle, install]", job(self.release, "attest"))
        for name in ("attest", "publish"):
            self.assertIn("if: ${{ inputs.publish }}", job(self.release, name))
        self.assertIn("sha256sum install.* ssjack_*", job(self.release, "bundle"))

    def test_release_build_restores_no_shared_cache(self):
        self.assertIn("cache: false", job(self.release, "build"))
        self.assertNotIn("cache: true", self.release)


if __name__ == "__main__":
    unittest.main()
