#!/usr/bin/env python3
"""Build every board env and populate the web flasher.

For each env this copies bootloader / partition table / boot_app0 / application
into webflasher/firmware/<board>/ and writes an ESP Web Tools manifest that
flashes the four images at their real offsets.

Usage:  python tools/build_all.py [env ...]
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / ".pio" / "build"
WEB = ROOT / "webflasher"
FW = WEB / "firmware"
VERSION = "1.0.0"
NAME = "ESP DNS AdBlock"

# env -> (chipFamily, board folder, display name)
BOARDS = {
    "c3": ("ESP32-C3", "esp32-c3", "ESP32-C3"),
    "c6": ("ESP32-C6", "esp32-c6", "ESP32-C6"),
    "s3": ("ESP32-S3", "esp32-s3", "ESP32-S3"),
    "esp32dev": ("ESP32", "esp32", "ESP32 (DevKit)"),
}

PARTS = [
    ("partitions.bin", 0x8000),
    ("boot_app0.bin", 0xE000),
    ("firmware.bin", 0x10000),
]

# The classic ESP32 keeps its second-stage bootloader at 0x1000; the newer
# RISC-V/Xtensa-S chips (C3/C6/S3) at 0x0. Writing it at the wrong offset makes
# the ROM print "flash read err" and reboot forever.
BOOTLOADER_OFFSET = {"esp32dev": 0x1000}


def find_boot_app0():
    hits = sorted((Path.home() / ".platformio" / "packages").glob(
        "framework-arduinoespressif32*/tools/partitions/boot_app0.bin"))
    if not hits:
        raise SystemExit("boot_app0.bin not found under ~/.platformio/packages")
    return hits[0]


def main():
    envs = sys.argv[1:] or list(BOARDS)
    unknown = [e for e in envs if e not in BOARDS]
    if unknown:
        raise SystemExit(f"unknown env(s): {unknown}; known: {list(BOARDS)}")

    boot_app0 = find_boot_app0()

    for env in envs:
        family, board, label = BOARDS[env]
        cmd = [sys.executable, "-m", "platformio", "run", "-e", env]
        print("+", " ".join(cmd), flush=True)
        subprocess.run(cmd, cwd=ROOT, check=True)

        out = FW / board
        out.mkdir(parents=True, exist_ok=True)
        parts = [("bootloader.bin", BOOTLOADER_OFFSET.get(env, 0x0))] + PARTS
        for name, _ in parts:
            src = BUILD / env / name
            if name == "boot_app0.bin":
                src = boot_app0
            if not src.exists():
                raise SystemExit(f"missing {src}")
            shutil.copy2(src, out / name)

        manifest = {
            "name": f"{NAME} ({label})",
            "version": VERSION,
            "new_install_prompt_erase": True,
            "builds": [{
                "chipFamily": family,
                "parts": [{"path": f"firmware/{board}/{n}", "offset": o} for n, o in parts],
            }],
        }
        (WEB / f"manifest-{env}.json").write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(f"  -> {board}: {(out / 'firmware.bin').stat().st_size:,} B app image")


if __name__ == "__main__":
    main()
