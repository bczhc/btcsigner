"""Host Rust line coverage, including binaries launched by integration tests."""
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[1]


def run_tests(work):
    env = dict(os.environ, CARGO_TARGET_DIR=str(work / "target"),
               LLVM_PROFILE_FILE=str(work / "%p-%m.profraw"),
               RUSTFLAGS="-C instrument-coverage")
    result = subprocess.run(
        ["cargo", "test", "--workspace", "--locked", "--tests", "--lib", "--bins",
         "--message-format=json-render-diagnostics"],
        env=env, cwd=ROOT, stdout=subprocess.PIPE, text=True,
    )
    binaries = set()
    for line in result.stdout.splitlines():
        if not line.startswith("{"):
            print(line)
            continue
        item = json.loads(line)
        if item.get("executable") and "custom-build" not in item["target"]["kind"]:
            binaries.add(item["executable"])
    result.check_returncode()
    return binaries


def export(work, binaries):
    profile = work / "test.profdata"
    subprocess.run([os.getenv("LLVM_PROFDATA", "llvm-profdata"), "merge", "-sparse",
                    *work.glob("*.profraw"), "-o", profile], check=True)
    objects = [arg for binary in sorted(binaries) for arg in ("-object", binary)]
    return subprocess.check_output(
        [os.getenv("LLVM_COV", "llvm-cov"), "export", "-format=lcov",
         f"-instr-profile={profile}", *objects], cwd=ROOT, text=True,
    )


def report(data):
    counts = {}
    for record in data.split("end_of_record"):
        lines = record.strip().splitlines()
        if not lines or not lines[0].startswith("SF:"):
            continue
        source = Path(lines[0][3:]).resolve()
        if not source.is_relative_to(ROOT):
            continue
        path = source.relative_to(ROOT).as_posix()
        if "/tests/" in path or not re.match(r"(crates/[^/]+/)?src/.*\.rs$", path):
            continue
        # In this workspace inline tests live in a trailing mod tests.
        code = source.read_text()
        tests = re.search(r"^#\[cfg\(test\)\]\s+mod tests\s*\{", code, re.M)
        end = code.count("\n", 0, tests.start()) + 1 if tests else len(code) + 1
        module = path.split("/")[1] if path.startswith("crates/") else "cli"
        for line in lines:
            if line.startswith("DA:"):
                number, hits = map(int, line[3:].split(",")[:2])
                if number < end:
                    counts.setdefault(module, {})[path, number] = hits
    if not counts:
        raise RuntimeError("No workspace lines found")
    counts["TOTAL"] = {k: v for group in counts.values() for k, v in group.items()}
    for name, group in counts.items():
        hit = sum(n > 0 for n in group.values())
        print(f"{name:24} {hit:5}/{len(group):5}  {hit / len(group):.2%}")


if __name__ == "__main__":
    os.chdir(ROOT)
    with TemporaryDirectory(prefix="btcsigner-coverage-") as tmp:
        work = Path(tmp)
        report(export(work, run_tests(work)))
