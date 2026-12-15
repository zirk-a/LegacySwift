#!/usr/bin/env python3
import argparse, tarfile
from pathlib import Path
p = argparse.ArgumentParser(description="Prepare Swift 5.6.3 ARMv7 import resources from a locally installed toolchain.")
p.add_argument("--resource-dir", required=True, type=Path)
p.add_argument("--output", required=True, type=Path)
a = p.parse_args()
root = a.resource_dir.resolve()
if not (root / "iphoneos/Swift.swiftmodule").is_dir():
    p.error("Expected the usr/lib/swift directory of a Swift 5.6.3 toolchain")
def include(info):
    if Path(info.name).name.startswith("._") or info.name.endswith((".dylib", ".a", ".dSYM")):
        return None
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    return info
with a.output.open("xb") as out:
    with tarfile.open(fileobj=out, mode="w:gz", dereference=True) as t:
        t.add(root / "iphoneos", arcname="iphoneos", filter=include)
        for name in ("shims", "clang", "apINotes", "apinotes", "APINotes", "apiNotes"):
            if (root / name).is_dir():
                t.add(root / name, arcname=name, filter=include)
        for f in sorted(root.iterdir()):
            if f.is_file() and f.suffix in (".yaml", ".json", ".modulemap", ".apinotes"):
                t.add(f, arcname=f.name, filter=include)
print(a.output)
