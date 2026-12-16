"""Temporary source upgrade of Authkestra's RSA 0.9 dependency; never a production fork."""
import json
import pathlib
import shutil
import subprocess
import tempfile
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent

def run(*args, cwd=ROOT, **kwargs):
    return subprocess.run(args, cwd=cwd, check=True, text=True, **kwargs)

metadata = json.loads(run("cargo", "metadata", "--locked", "--format-version", "1",
                          capture_output=True).stdout)
original = tomllib.loads((ROOT / "Cargo.lock").read_text())
with tempfile.TemporaryDirectory(prefix="forma-rsa-upgrade-") as directory:
    work = pathlib.Path(directory)
    fixture = work / "fixture"
    shutil.copytree(ROOT, fixture, ignore=shutil.ignore_patterns("target", "dependency-tree.txt", "rsa-evidence"))
    config = ["[patch.crates-io]"]
    # The published lock shows only engine depends on RSA 0.9 at runtime.
    # Resource declares it solely as a dev-dependency; do not patch that crate.
    for name in ("authkestra-engine",):
        package, = (p for p in metadata["packages"] if p["name"] == name)
        assert package["version"] == "0.16.0"
        source = work / name
        shutil.copytree(pathlib.Path(package["manifest_path"]).parent, source)
        manifest = source / "Cargo.toml"
        s = manifest.read_text()
        anchor = '[dependencies.rsa]\nversion = "0.9.6"'
        assert s.count(anchor) == 1, f"RSA dependency anchor changed for {name}"
        # Retain exact version already in the original lock via jsonwebtoken.
        s = s.replace(anchor, '[dependencies.rsa]\nversion = "=0.10.0"\nfeatures = ["encoding"]')
        manifest.write_text(s)
        if name == "authkestra-engine":
            token = source / "src/token/mod.rs"
            s = token.read_text()
            for old, new in (("rsa_key.n().to_bytes_be()", "rsa_key.n_bytes()"),
                             ("rsa_key.e().to_bytes_be()", "rsa_key.e_bytes()")):
                assert s.count(old) == 1, f"RSA API anchor changed: {old}"
                s = s.replace(old, new)
            token.write_text(s)
        config.append(f'{name} = {{ path = "{source}" }}')
    (fixture / ".cargo").mkdir(exist_ok=True)
    (fixture / ".cargo" / "config.toml").write_text("\n".join(config) + "\n")
    # Avoid refreshing unrelated registry packages; resolve only the local overrides.
    run("cargo", "metadata", "--offline", "--format-version", "1", cwd=fixture,
        stdout=subprocess.DEVNULL)
    lock = tomllib.loads((fixture / "Cargo.lock").read_text())
    assert [p["version"] for p in lock["package"] if p["name"] == "rsa"] == ["0.10.0"], "old RSA remains"
    def registry(data):
        return {(p["name"], p["version"], p.get("source"), p.get("checksum"))
                for p in data["package"] if p.get("source", "").startswith("registry+")}
    assert registry(lock) <= registry(original), "unrelated registry dependency drift"
    evidence = ROOT / "rsa-evidence"
    evidence.mkdir(exist_ok=True)
    shutil.copy2(fixture / "Cargo.lock", evidence / "Cargo.lock")
    run("cargo", "tree", "--offline", "--locked", cwd=fixture,
        stdout=(evidence / "dependency-tree.txt").open("w"))
    # Count Chrono references across exact package sources, including test code;
    # this is a migration inventory, not an estimate of effort or API compatibility.
    for package in metadata["packages"]:
        if package["name"].startswith("authkestra-"):
            paths = pathlib.Path(package["manifest_path"]).parent.joinpath("src").rglob("*.rs")
            count = sum(p.read_text().count("chrono::") for p in paths)
            print(f"Chrono references {package['name']}: {count}", flush=True)
    run("cargo", "test", "--offline", "--locked", cwd=fixture)
    run("python3", "presign_probe.py", cwd=fixture)
    shutil.copy2(ROOT.parents[2] / "deny.toml", fixture / "deny.toml")
    # Preserve the policy outcome as the job outcome. Do not ignore Chrono.
    run("cargo", "deny", "--locked", "check", cwd=fixture)
