"""Writes the release tag into the install commands of the release notes."""

import re
import sys

TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9][A-Za-z0-9.-]*)?")

# Each command must be there exactly once; otherwise the notes were edited
# without this script.
COMMANDS = {
    "/releases/latest/download/install.sh\n": "/releases/download/{tag}/install.sh\n",
    "\nsh install.sh\n": "\nsh install.sh --version {tag}\n",
    "/releases/latest/download/install.ps1 ": "/releases/download/{tag}/install.ps1 ",
    "-File .\\install.ps1\n": "-File .\\install.ps1 -Version {tag}\n",
}


def pin(notes: str, tag: str) -> str:
    if not TAG.fullmatch(tag):
        raise ValueError("invalid version tag")
    for command, pinned in COMMANDS.items():
        if notes.count(command) != 1:
            raise ValueError(f"expected once in the release notes: {command.strip()}")
        notes = notes.replace(command, pinned.format(tag=tag))
    if "/latest" in notes:
        raise ValueError("the release notes still name the latest release")
    return notes


if __name__ == "__main__":
    source, target, version = sys.argv[1:]
    with open(source, encoding="utf-8", newline="") as file:
        text = pin(file.read(), version)
    with open(target, "w", encoding="utf-8", newline="") as file:
        file.write(text)
