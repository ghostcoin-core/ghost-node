"""Exercise signed cash returns under the current rules and two test projections.

Only the go test invocation sees the temporary replacement files. This
compares isolated blocks on identical parent state. A schedule is never
selected by an activation height or by a running node.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent.parent
CASES = ("complete", "partial", "deposits", "payments", "mixed")
TESTS = ("TestReturnNativeGas", "TestGuardReturnBlock", "TestEscrowReturnBlocks")


def simulate(folder, charge, allowance):
    replacements = {}
    for path, declaration, old, new in [
        ("core/vm/escrow_natives.go", "EscrowRecommitGas     uint64", 31_000, charge),
        ("core/ghostpriv/policy_action.go", "ActionCallGas uint64", 250_000, allowance),
        ("core/types/tx_ghost_action.go", "GhostPolicyActionGas", 23_311_536,
         23_311_536 + allowance - 250_000),
    ]:
        source = ROOT / path
        original = source.read_text()
        token = f"{declaration} = {old:_}"
        if original.count(token) != 1:
            raise SystemExit(f"Revisit the return comparison at {path}")
        if old != new:
            copy = folder / source.name
            copy.write_text(original.replace(token, f"{declaration} = {new:_}"))
            replacements[str(source)] = str(copy)
    opts = []
    if replacements:
        overlay = folder / "projection.json"
        overlay.write_text(json.dumps({"Replace": replacements}))
        opts.append(f"-overlay={overlay}")
    print(f"Return charge {charge}, action allowance {allowance}", flush=True)
    result = subprocess.run([
        "go", "test", "-mod=readonly", "-count=1", "-tags", "ghostrelease",
        *opts, "-v", "-run", "^(" + "|".join(TESTS) + ")$",
        "./core/ghostpriv", "./core/vm",
    ], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    print(result.stdout, end="", flush=True)
    result.check_returncode()
    for test in (*TESTS, *("TestEscrowReturnBlocks/" + name for name in CASES)):
        if result.stdout.count(f"--- PASS: {test} (") != 1:
            raise SystemExit(f"Missing passing test {test}")
    if result.stdout.count(f"escrow charge={charge} ") != len(CASES) + 1:
        raise SystemExit("Expected one disk measurement per mix and one for Guard")


def main():
    if not os.environ.get("GHOST_GUARD_CASES"):
        raise SystemExit("Use bash build/check-verifier-fixtures.sh returns")
    for charge, allowance in ((31_000, 250_000), (238_256, 250_000), (253_000, 265_000)):
        with tempfile.TemporaryDirectory() as folder:
            simulate(Path(folder), charge, allowance)


if __name__ == "__main__":
    main()
