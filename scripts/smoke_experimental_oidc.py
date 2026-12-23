"""Run the opt-in source checkout starter against the isolated bridge.

No production traffic or identity; the browser independently verifies signed
synthetic tokens. Cold compilation and warm sign-in are reported separately.
"""
import argparse
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time
import tomllib

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--reuse-target", type=Path, help="Reuse a Cargo target directory for an explicitly warm build")
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
runtime = root / "experiments/dependencies/authkestra-native"
chrome = next((p for n in ("google-chrome", "google-chrome-stable", "chromium")
               if (p := shutil.which(n))), None)
if chrome is None:
    raise SystemExit("Install Chrome/Chromium to run the browser smoke test")
env = dict(os.environ)
env.pop("CARGO_TARGET_DIR", None)

def run(args, cwd):
    subprocess.run(args, cwd=cwd, env=env, check=True)

start = time.monotonic()
run(["cargo", "build", "--locked", "-p", "forma", "--bin", "forma"], root)
cli = root / "target/debug/forma"
cli_build = time.monotonic() - start
with tempfile.TemporaryDirectory(prefix="forma-oidc-smoke-") as directory:
    work = Path(directory)
    project = work / "first-login"
    start = time.monotonic()
    run([str(cli), "new", "first-login", "--experimental-oidc-runtime-path", str(runtime)], work)
    scaffold = time.monotonic() - start
    # Audit the generated project, not just the bridge's own lockfile.
    tree = subprocess.check_output(["cargo", "tree", "--locked", "-e", "all"], cwd=project, env=env, text=True)
    if re.search(r"(^|[\s])chrono v[0-9]", tree):
        raise SystemExit("Active Chrono dependency in generated app")
    policy, replaced = re.subn(r"(?ms)^ignore = \[.*?^\]$", "ignore = []", (root / "deny.toml").read_text())
    if replaced != 1 or tomllib.loads(policy)["advisories"]["ignore"] != []:
        raise SystemExit("Unexpected advisory policy format")
    (project / "deny.toml").write_text(policy)
    run(["cargo", "deny", "--locked", "check"], project)
    if args.reuse_target:
        env["CARGO_TARGET_DIR"] = str(args.reuse_target.resolve())
    start = time.monotonic()
    run(["cargo", "build", "--locked"], project)
    compile_seconds = time.monotonic() - start
    run([str(cli), "test"], project)
    run(["cargo", "clippy", "--locked", "--all-targets", "--", "-D", "warnings"], project)
    if subprocess.run([str(cli), "inspect"], cwd=project, env=env,
                      capture_output=True).returncode == 0:
        raise SystemExit("Inspector must fail explicitly before a trace exists")
    def verify_login(expected_tier, should_pass=True):
        attempt = expected_tier if should_pass else "mismatch-" + expected_tier
        with (work / f"dev-{attempt}.log").open("w+") as log:
            start = time.monotonic()
            server = subprocess.Popen([str(cli), "dev"], cwd=project, env=env,
                                      stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            try:
                url = None
                for _ in range(600):
                    log.seek(0)
                    match = re.search(r"^Forma synthetic development preview: (http://127\.0\.0\.1:[0-9]+/)$",
                                      log.read(), re.MULTILINE)
                    if match:
                        url = match.group(1)
                        break
                    if server.poll() is not None:
                        raise RuntimeError("forma dev exited before listening")
                    time.sleep(0.1)
                if not url:
                    raise RuntimeError("No loopback startup URL")
                startup = time.monotonic() - start
                browser = subprocess.run(
                    [chrome, "--headless", "--no-sandbox", "--disable-gpu",
                     "--disable-dev-shm-usage", "--disable-background-networking",
                     "--no-first-run", "--no-default-browser-check",
                     "--virtual-time-budget=15000", "--dump-dom",
                     f"--user-data-dir={work / ('chrome-' + attempt)}",
                     url + "?auto=1&expected-tier=" + expected_tier],
                    capture_output=True, text=True, timeout=60, check=True, env=env)
                if not should_pass:
                    if ('data-result="failed"' not in browser.stdout or
                            'data-reason="unexpected signed tier"' not in browser.stdout):
                        raise RuntimeError("Independent mismatched-tier check did not fail as expected")
                    print("Independent mismatched-tier assertion rejected stale expectation.")
                    return None
                if ('data-result="verified"' not in browser.stdout or
                        'data-journey="direct"' not in browser.stdout or
                        f'data-tier="{expected_tier}"' not in browser.stdout):
                    reason = re.search(r'data-reason="([^"]*)"', browser.stdout)
                    raise RuntimeError("Browser did not verify synthetic login: " +
                                       (reason.group(1) if reason else "no verification marker"))
                warm = time.monotonic() - start
                trace = subprocess.check_output([str(cli), "inspect"], cwd=project, env=env, text=True)
                def ids(step, outcome):
                    return set(re.findall(rf"operation (\d+): {step} — {outcome} \(", trace))
                auth = ids("authentication", "accepted") & ids("authorization redirect", "returned")
                exchange = ids("pre-sign enrichment", "accepted") & ids("token exchange", "accepted")
                replay = ids("token exchange", "rejected")
                if not auth or not exchange or not replay or exchange & replay or auth & exchange:
                    raise RuntimeError("Inspector did not reflect the observed authorization, signing and replay operations")
                links = re.findall(r"journey (\d+): operation (\d+) \+ operation (\d+) \(verified exchange\)", trace)
                if len(links) != 1 or links[0][0] != links[0][1] or links[0][1] not in auth or links[0][2] not in exchange or links[0][2] in replay:
                    raise RuntimeError("Inspector did not link only the successful code exchange")
                files = sorted((project / ".forma-preview").glob("run-*.events"))
                if not files:
                    raise RuntimeError("Missing observed Inspector trace")
                raw = files[-1].read_text()
                if any(not re.fullmatch(r"(?:[0-9]+ (authentication|authorization_redirect|pre_sign_enrichment|token_exchange) (accepted|rejected|returned) [0-9]+|link [0-9]+ [0-9]+)", line) for line in raw.splitlines()):
                    raise RuntimeError("Unexpected data in Inspector storage")
                if files[-1].stat().st_mode & 0o077:
                    raise RuntimeError("Inspector file is not private")
                snapshot = Path(subprocess.check_output([str(cli), "inspect", "--ui", "--no-open"],
                                                        cwd=project, env=env, text=True).strip())
                if (snapshot.parent != project / ".forma-preview" or snapshot.stat().st_mode & 0o077):
                    raise RuntimeError("Visual Inspector snapshot is not private")
                view = subprocess.run(
                    [chrome, "--headless", "--no-sandbox", "--disable-gpu",
                     "--disable-dev-shm-usage", "--disable-background-networking",
                     "--no-first-run", "--no-default-browser-check", "--dump-dom",
                     f"--user-data-dir={work / ('inspector-' + attempt)}", snapshot.as_uri()],
                    capture_output=True, text=True, timeout=30, check=True, env=env).stdout
                if (view.count("<details>") != sum(not line.startswith("link ") for line in raw.splitlines()) or
                        'class="outcome rejected">rejected' not in view or
                        'class="step">pre-sign enrichment' not in view or
                        f'aria-label="Journey {links[0][0]}"' not in view or
                        not any(f'aria-label="Operation {op} · unlinked"' in view for op in replay) or
                        "default-src 'none'" not in view or "<script" in view):
                    raise RuntimeError("Visual Inspector did not render all observed safe events")
                print("Visual Inspector: browser rendered the verified journey and independent replay rejection.")
                print("Inspector: observed operations, pre-sign decision and replay denial verified; fixed-schema storage only.")
                print(f"Verified signed tier {expected_tier}: startup {startup:.1f}s; browser login {warm:.1f}s")
                return startup, warm
            finally:
                if server.poll() is None:
                    os.killpg(server.pid, signal.SIGTERM)
                    try:
                        server.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        os.killpg(server.pid, signal.SIGKILL)
                        server.wait()

    startup, warm = verify_login("gold")
    build_kind = "cached" if args.reuse_target else "cold target"
    print(f"CLI build: {cli_build:.1f}s; scaffold: {scaffold:.1f}s; "
          f"{build_kind} application build: {compile_seconds:.1f}s; "
          f"warm startup: {startup:.1f}s; warm browser login: {warm:.1f}s")
    print("Generated starter: independent browser verification and replay denial passed.")

    # Edit only the generated developer-owned application; no change to the runtime or browser.
    source = project / "src/main.rs"
    content = source.read_text()
    old_tier = 'const MEMBERSHIP_TIER: &str = "gold";'
    if content.count(old_tier) != 1:
        raise RuntimeError("Starter must expose exactly one editable membership tier")
    source.write_text(content.replace(old_tier, 'const MEMBERSHIP_TIER: &str = "silver";'))
    run([str(cli), "test"], project)
    verify_login("silver")
    verify_login("gold", should_pass=False)
    print("Developer-edited claim verified: gold to silver in both separately signed tokens.")

    # The local reader never echoes corrupt or free-form trace data.
    latest = sorted((project / ".forma-preview").glob("run-*.events"))[-1]
    sentinel = "PRIVATE_SENTINEL_NOT_ALLOWED"
    with latest.open("a") as log:
        log.write(f"1 authentication {sentinel} 0\n")
    malformed = subprocess.run([str(cli), "inspect"], cwd=project, env=env, capture_output=True, text=True)
    if malformed.returncode == 0 or sentinel in malformed.stdout + malformed.stderr:
        raise RuntimeError("Malformed Inspector record was accepted or disclosed")
    before = set((project / ".forma-preview").glob("inspector-*.html"))
    malformed_ui = subprocess.run([str(cli), "inspect", "--ui", "--no-open"], cwd=project,
                                  env=env, capture_output=True, text=True)
    if (malformed_ui.returncode == 0 or sentinel in malformed_ui.stdout + malformed_ui.stderr or
            set((project / ".forma-preview").glob("inspector-*.html")) != before):
        raise RuntimeError("Visual Inspector exported or disclosed malformed data")
    print("Both Inspector modes rejected malformed trace without disclosing its contents.")
