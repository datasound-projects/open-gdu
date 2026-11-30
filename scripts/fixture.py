#!/usr/bin/env python3
"""Create a new isolated storage fixture and print its path."""
from pathlib import Path
import os
import tempfile
import time

root = Path(tempfile.mkdtemp(prefix="open-gdu-fixture-")) / "Studio Workspace"
entries = [
    ("Media/Field recordings/Session 01.wav", 36, 127),
    ("Media/Field recordings/Session 02.wav", 20, 121),
    ("Media/Video/Sequence 01.mov", 139, 47),
    ("Media/Video/Sequence 02.mov", 90, 67),
    ("Media/Photography/Frame 034.dng", 17, 395),
    ("Media/Photography/Frame 054.dng", 28, 408),
    ("Projects/Aurora/target/debug/aurora.o", 122, 6),
    ("Projects/Aurora/target/release/aurora.o", 55, 19),
    ("Projects/Aurora/assets/preview.webp", 38, 55),
    ("Downloads/Aurora SDK installer.dmg", 88, 405),
    ("Downloads/Workshop archive.zip", 27, 687),
    ("Downloads/Sample kit.zip", 32, 73),
    ("Research/Models/encoder.gguf", 71, 21),
    ("Research/Models/decoder.gguf", 45, 172),
    ("Research/Datasets/measurements.parquet", 19, 182),
    ("Backups/February/Studio export.tar", 48, 663),
    ("Documents/Reference collection.pdf", 42, 818),
    ("Documents/Planning brief.pdf", 19, 14),
    ("Music/Sample kit.zip", 32, 25),
    ("Music/Studio master.flac", 18, 185),
]
seed = os.urandom(1 << 20)
for i, (name, mib, age) in enumerate(entries):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    prefix = b"sample kit" if name.endswith("Sample kit.zip") else name.encode()
    with path.open("wb") as file:
        file.write(prefix)
        block = memoryview(seed)
        for _ in range(mib - 1):
            file.write(block)
        file.write(block[: (1 << 20) - len(prefix)])
    timestamp = time.time() - age * 86_400
    os.utime(path, (timestamp, timestamp))
(root / "Projects/Aurora/Cargo.toml").write_text('[package]\nname = "aurora"\n')
for i in range(132):
    (root / "Documents" / f"Note {i + 1:03}.md").write_text(f"# Studio note {i + 1}\n")
print(root)
