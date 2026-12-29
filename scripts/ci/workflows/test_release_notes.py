"""The published notes install the release they belong to."""

from pathlib import Path
import unittest

from release_notes import pin

ROOT = Path(__file__).resolve().parents[3]


class ReleaseNotesTests(unittest.TestCase):
    def setUp(self):
        self.notes = (ROOT / "RELEASE-NOTES.md").read_text(encoding="utf-8")

    def test_every_command_names_the_tag(self):
        for tag in ("v1.2.3", "v1.2.3-rc.1"):
            text = pin(self.notes, tag)
            self.assertNotIn("/latest", text)
            base = "https://github.com/PHPCraftdream/ssjack/releases/download/" + tag
            for line in (
                "curl -fsSLO " + base + "/install.sh",
                "sh install.sh --version " + tag,
                "Invoke-WebRequest -UseBasicParsing " + base + "/install.ps1 -OutFile install.ps1",
                "powershell -ExecutionPolicy Bypass -File .\\install.ps1 -Version " + tag,
            ):
                self.assertEqual(text.splitlines().count(line), 1, line)

    def test_changed_commands_and_wrong_tags_are_refused(self):
        with self.assertRaises(ValueError):
            pin(self.notes.replace("\nsh install.sh\n", "\nbash install.sh\n"), "v1.2.3")
        with self.assertRaises(ValueError):
            pin(self.notes + "\nhttps://github.com/PHPCraftdream/ssjack/releases/latest\n", "v1.2.3")
        for tag in ("", "1.2.3", "v1.2", "v1.2.3 ", "v1.2.3;x", "v1.2.3\n"):
            with self.assertRaises(ValueError):
                pin(self.notes, tag)


if __name__ == "__main__":
    unittest.main()
