"""Run the opt-in source checkout starter against the isolated bridge.

No production traffic or identity; the browser independently verifies signed
synthetic tokens. The clean-install mode measures the installed CLI, isolated
Cargo caches, cold server startup and first verified login against the #7 gate.
"""
import argparse
import http.cookiejar
import json
import urllib.error
import urllib.parse
import urllib.request
import os
import platform
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time
import tomllib

parser = argparse.ArgumentParser(description=__doc__)
mode = parser.add_mutually_exclusive_group()
mode.add_argument("--reuse-target", type=Path, help="Reuse a Cargo target directory for an explicitly warm build")
mode.add_argument("--clean-install", action="store_true",
                  help="Install the CLI and build the app with fresh Cargo caches; enforce the 300-second onboarding gate")
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
chrome = next((p for n in ("google-chrome", "google-chrome-stable", "chromium")
               if (p := shutil.which(n))), None)
if chrome is None:
    raise SystemExit("Install Chrome/Chromium to run the browser smoke test")
env = dict(os.environ)
env.pop("CARGO_TARGET_DIR", None)

ONBOARDING_LIMIT = 300

def run(command, cwd, timeout=None):
    subprocess.run(command, cwd=cwd, env=env, check=True, timeout=timeout)

def remaining(deadline):
    if deadline is None:
        return None
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise RuntimeError("Clean-install onboarding exceeded the 300-second budget")
    return seconds

with tempfile.TemporaryDirectory(prefix="forma-oidc-smoke-") as directory:
    work = Path(directory)
    project = work / "first-login"
    # Start with prerequisites installed and the trusted checkout present.
    # No previously built CLI, Cargo registry/git cache or application target.
    if args.clean_install:
        env["CARGO_HOME"] = str(work / "cargo-home")
        env["CARGO_TARGET_DIR"] = str(work / "cli-target")
        print(f"Clean-install environment: {platform.platform()} "
              f"({platform.machine()}, {os.cpu_count()} logical CPUs)", flush=True)
        print("Revision: " + subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=root, env=env, text=True).strip(), flush=True)
    smoke_started = time.monotonic()
    deadline = smoke_started + ONBOARDING_LIMIT if args.clean_install else None
    if args.clean_install:
        run(["cargo", "install", "--locked", "--path", "crates/forma",
             "--root", str(work / "install")], root, remaining(deadline))
        cli = work / "install/bin/forma"
        # Ensure the generated project cannot reuse the CLI compilation target.
        env["CARGO_TARGET_DIR"] = str(work / "app-target")
    else:
        run(["cargo", "build", "--locked", "-p", "forma", "--bin", "forma"], root)
        cli = root / "target/debug/forma"
    cli_build = time.monotonic() - smoke_started
    if not cli.is_file():
        raise RuntimeError("CLI build/install did not produce the expected executable")
    if not args.clean_install:
        run([str(cli), "doctor", "--experimental-oidc"], work)
    start = time.monotonic()
    run([str(cli), "new", "first-login", "--experimental-oidc"], work, remaining(deadline))
    scaffold = time.monotonic() - start

    def audit_generated_project_and_doctor():
        if args.clean_install:
            run([str(cli), "doctor", "--experimental-oidc"], work)
        run([str(cli), "doctor"], project)
        missing = subprocess.run([str(cli), "doctor"], cwd=project, env={**env, "PATH": ""},
                                 capture_output=True, text=True)
        if (missing.returncode == 0 or "[missing] rustup on PATH" not in missing.stdout
                or "Install Rust using rustup" not in missing.stdout
                or "[missing] OpenSSL on PATH" not in missing.stdout):
            raise RuntimeError("Doctor did not diagnose missing prerequisites")
        # Audit the generated project, not just the bridge's own lockfile.
        tree = subprocess.check_output(["cargo", "tree", "--locked", "-e", "all"], cwd=project, env=env, text=True)
        if re.search(r"(^|[\s])chrono v[0-9]", tree):
            raise SystemExit("Active Chrono dependency in generated app")
        policy, replaced = re.subn(r"(?ms)^ignore = \[.*?^\]$", "ignore = []", (root / "deny.toml").read_text())
        if replaced != 1 or tomllib.loads(policy)["advisories"]["ignore"] != []:
            raise SystemExit("Unexpected advisory policy format")
        (project / "deny.toml").write_text(policy)
        run(["cargo", "deny", "--locked", "check"], project)

    def verify_tests():
        report = subprocess.check_output([str(cli), "test"], cwd=project, env=env, text=True)
        for name in ("active_account_signs_in_and_inactive_account_is_denied",
                     "unknown_client_and_unregistered_redirect_are_refused",
                     "protocol_claims_cannot_be_overwritten",
                     "separates_claims_and_requires_profile"):
            if f"test tests::{name} ... ok" not in report:
                raise SystemExit(f"Starter regression did not run: {name}")
        run(["cargo", "clippy", "--locked", "--all-targets", "--", "-D", "warnings"], project)

    if args.reuse_target:
        env["CARGO_TARGET_DIR"] = str(args.reuse_target.resolve())
    # The generated dependency graph must pass its audit before any app code
    # runs in either mode. This CI-only cost is included in the conservative
    # end-to-end cold measurement, not hidden from the user.
    audit_started = time.monotonic()
    audit_generated_project_and_doctor()
    audit_seconds = time.monotonic() - audit_started
    if not args.clean_install:
        start = time.monotonic()
        run(["cargo", "build", "--locked"], project)
        compile_seconds = time.monotonic() - start
        verify_tests()
    if subprocess.run([str(cli), "inspect"], cwd=project, env=env,
                      capture_output=True).returncode == 0:
        raise SystemExit("Inspector must fail explicitly before a trace exists")
    def verify_login(expected_tier, should_pass=True, resumed=False, denied=False):
        attempt = ("denied-" if denied else "") + ("resumed-" if resumed else "") + (expected_tier if should_pass else "mismatch-" + expected_tier)
        first_deadline = deadline if attempt == "gold" else None
        remaining(first_deadline)
        with (work / f"dev-{attempt}.log").open("a+", errors="replace") as log:
            start = time.monotonic()
            server = subprocess.Popen([str(cli), "dev"] + (["--mock-external"] if resumed else []), cwd=project, env=env,
                                      stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            watcher = live_browser = None
            try:
                url = None
                startup_deadline = first_deadline if first_deadline is not None else time.monotonic() + 60
                while time.monotonic() < startup_deadline:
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
                # Exercise malformed wire envelopes through the actual generated app,
                # in both direct and mock-external modes, before any authentication.
                files = sorted((project / ".forma-preview").glob("run-*.events"))
                if not files:
                    raise RuntimeError("Missing current Inspector trace")
                current_trace = files[-1]
                before = current_trace.read_bytes()
                client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                valid = {
                    "client_id": "native-demo",
                    "redirect_uri": url + "callback",
                    "response_type": "code",
                    "scope": "openid profile",
                    "state": "wire-state",
                    "nonce": "wire-nonce",
                    "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                    "code_challenge_method": "S256",
                }
                encoded = urllib.parse.urlencode(valid)
                for query in (
                    urllib.parse.urlencode({k: v for k, v in valid.items() if k != "nonce"}),
                    urllib.parse.urlencode({**valid, "scope": "openid admin"}),
                    encoded + "&%73tate=duplicate",
                    urllib.parse.urlencode({**valid, "redirect_uri": url + "wrong"}),
                    urllib.parse.urlencode({**valid, "code_challenge_method": "plain"}),
                ):
                    request = urllib.request.Request(
                        url + "authorize?" + query, headers={"Sec-Fetch-Site": "same-origin"}
                    )
                    try:
                        with client.open(request, timeout=10):
                            raise RuntimeError("Invalid authorization unexpectedly accepted")
                    except urllib.error.HTTPError as error:
                        if error.code != 400 or error.headers.get("Location") or error.headers.get("Set-Cookie"):
                            raise RuntimeError("Invalid authorization redirected or started a journey") from error
                malformed = urllib.parse.urlencode({
                    "grant_type": "authorization_code",
                    "client_id": "native-demo",
                    "redirect_uri": url + "callback",
                    "code": "invalid-code",
                    "code_verifier": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
                    "scope": "openid",
                }).encode()
                try:
                    with client.open(urllib.request.Request(url + "token", data=malformed), timeout=10):
                        raise RuntimeError("Invalid token envelope unexpectedly accepted")
                except urllib.error.HTTPError as error:
                    if (error.code != 400 or error.headers.get("Cache-Control") != "no-store"
                            or json.load(error).get("error") != "invalid_request"):
                        raise RuntimeError("Invalid token envelope did not fail closed") from error
                if before != current_trace.read_bytes():
                    raise RuntimeError("Malformed wire request created attributable trace events")
                if resumed:
                    # Keep one browser tab open while the real runtime writes events.
                    # DevTools is test-only, on an ephemeral loopback port.
                    watch_log = work / "live-watch.log"
                    with watch_log.open("w") as out:
                        watcher = subprocess.Popen([str(cli), "inspect", "--ui", "--watch", "--no-open"],
                                                   cwd=project, env=env, stdout=out, stderr=subprocess.STDOUT,
                                                   start_new_session=True)
                    def wait_until(callback, description):
                        for _ in range(150):
                            if watcher.poll() is not None or (live_browser and live_browser.poll() is not None):
                                raise RuntimeError("Live Inspector or its browser exited")
                            result = callback()
                            if result:
                                return result
                            time.sleep(0.1)
                        raise RuntimeError("Timed out: " + description)
                    def live_file():
                        for line in watch_log.read_text().splitlines():
                            candidate = Path(line)
                            if candidate.parent == project / ".forma-preview" and candidate.name.startswith("inspector-live-") and candidate.is_file():
                                return candidate
                    live_path = wait_until(live_file, "private watch file")
                    profile = work / "live-chrome"
                    live_browser = subprocess.Popen(
                        [chrome, "--headless", "--no-sandbox", "--disable-gpu",
                         "--disable-dev-shm-usage", "--disable-background-networking",
                         "--no-first-run", "--no-default-browser-check",
                         "--remote-debugging-port=0", f"--user-data-dir={profile}", live_path.as_uri()],
                        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                    def debug_port():
                        try:
                            return int((profile / "DevToolsActivePort").read_text().splitlines()[0])
                        except (OSError, ValueError, IndexError):
                            return None
                    port = wait_until(debug_port, "browser debugging port")
                    devtools = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    tab_ids = set()
                    def live_check(marker):
                        raw_path = sorted((project / ".forma-preview").glob("run-*.events"))[-1]
                        count = sum(not line.startswith(("link ", "flow ")) for line in raw_path.read_text().splitlines())
                        expected = f"Forma Live Inspector · {count} events"
                        def updated():
                            try:
                                with devtools.open(f"http://127.0.0.1:{port}/json/list", timeout=1) as response:
                                    tabs = json.load(response)
                                matches = [tab for tab in tabs if tab.get("type") == "page" and tab.get("url") == live_path.as_uri() and tab.get("title") == expected]
                                if len(matches) != 1 or marker not in live_path.read_text():
                                    return False
                                tab_ids.add(matches[0]["id"])
                                return True
                            except (OSError, ValueError):
                                return False
                        wait_until(updated, expected)
                        if len(tab_ids) != 1 or live_path.stat().st_mode & 0o077:
                            raise RuntimeError("Live Inspector changed tab or lost private permissions")
                    live_check("No completed events recorded yet.")
                login_started = time.monotonic()
                browser = subprocess.run(
                    [chrome, "--headless", "--no-sandbox", "--disable-gpu",
                     "--disable-dev-shm-usage", "--disable-background-networking",
                     "--no-first-run", "--no-default-browser-check",
                     "--virtual-time-budget=15000", "--dump-dom",
                     f"--user-data-dir={work / ('chrome-' + attempt)}",
                     url + "?auto=1&expected-tier=" + expected_tier],
                    capture_output=True, text=True,
                    timeout=min(60, remaining(first_deadline)) if first_deadline is not None else 60,
                    check=True, env=env)
                if denied:
                    if 'data-result="verified"' in browser.stdout:
                        raise RuntimeError("Denied sign-in policy still produced a verified login")
                    trace = subprocess.check_output([str(cli), "inspect"], cwd=project, env=env, text=True)
                    if (not re.search(r"component 4: required check — rejected \(\d+ ms\) — policy deny: attribute mismatch", trace)
                            or "token exchange" in trace or "authorization redirect" in trace):
                        raise RuntimeError("Policy denial was not enforced and explained")
                    snapshot = Path(subprocess.check_output([str(cli), "inspect", "--ui", "--no-open"],
                                                            cwd=project, env=env, text=True).strip())
                    if '<span class="node-reason">policy deny: attribute mismatch</span>' not in snapshot.read_text():
                        raise RuntimeError("Policy denial missing from the flow view")
                    print("Developer-denied sign-in policy stopped issuance and was explained safely.")
                    return None
                if not should_pass:
                    if ('data-result="failed"' not in browser.stdout or
                            'data-reason="unexpected signed tier"' not in browser.stdout):
                        raise RuntimeError("Independent mismatched-tier check did not fail as expected")
                    print("Independent mismatched-tier assertion rejected stale expectation.")
                    return None
                if ('data-result="verified"' not in browser.stdout or
                        ('data-journey="resumed"' if resumed else 'data-journey="direct"') not in browser.stdout or
                        f'data-tier="{expected_tier}"' not in browser.stdout):
                    reason = re.search(r'data-reason="([^"]*)"', browser.stdout)
                    raise RuntimeError("Browser did not verify synthetic login: " +
                                       (reason.group(1) if reason else "no verification marker"))
                verified_at = time.monotonic()
                warm = verified_at - login_started
                if attempt == "gold":
                    if not 0 < warm <= verified_at - smoke_started:
                        raise RuntimeError("Invalid first verified login timing")
                    elapsed = verified_at - smoke_started
                    if args.clean_install:
                        print(f"Clean-install start to first verified browser result: {elapsed:.3f}s "
                              "(fresh Cargo home and targets; includes CLI install, scaffold, "
                              "preflight/audit, cold dev startup, wire probes and browser verification; "
                              "excludes checkout, prerequisite installation and later regression tests)", flush=True)
                        if elapsed > ONBOARDING_LIMIT:
                            raise RuntimeError("Clean-install onboarding exceeded the 300-second budget")
                    else:
                        target = "reused" if args.reuse_target else "fresh"
                        print(f"CLI build start to first verified browser result: {elapsed:.3f}s "
                              f"({target} application target; includes preflight and audits; "
                              "excludes checkout and tool installation)", flush=True)
                trace = subprocess.check_output([str(cli), "inspect"], cwd=project, env=env, text=True)
                def ids(step, outcome):
                    return set(re.findall(rf"operation (\d+): {step} — {outcome} \(", trace))
                auth = (ids("external provider start", "waiting") & ids("external provider poll", "waiting") & ids("external provider poll", "accepted") if resumed else ids("authentication", "accepted")) & ids("authorization redirect", "returned")
                exchange = ids("pre-sign enrichment", "accepted") & ids("token exchange", "accepted")
                replay = ids("token exchange", "rejected")
                if not auth or not exchange or not replay or exchange & replay or auth & exchange:
                    raise RuntimeError("Inspector did not reflect the observed authorization, signing and replay operations")
                links = re.findall(r"journey (\d+): operation (\d+) \+ operation (\d+) \(verified exchange\)", trace)
                if len(links) != 1 or links[0][0] != links[0][1] or links[0][1] not in auth or links[0][2] not in exchange or links[0][2] in replay:
                    raise RuntimeError("Inspector did not link only the successful code exchange")
                if resumed:
                    live_check('data-node="exchange" data-observed="true"')
                    # Independent browser clients can be cancelled after waiting, but
                    # invalid CSRF must not create attributable resume/cancel events.
                    jar = http.cookiejar.CookieJar()
                    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))
                    params = urllib.parse.urlencode({
                        "client_id": "native-demo",
                        "redirect_uri": url + "callback",
                        "response_type": "code",
                        "scope": "openid profile",
                        "state": "not-a-trace-state",
                        "nonce": "not-a-trace-nonce",
                        "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                        "code_challenge_method": "S256",
                    })
                    request = urllib.request.Request(url + "authorize?" + params, headers={"Sec-Fetch-Site": "same-origin"})
                    with client.open(request, timeout=10) as waiting:
                        waiting_html = waiting.read().decode()
                        if waiting.status != 202:
                            raise RuntimeError("Expected external waiting checkpoint")
                    live_check('class="flow-node waiting" data-node="provider-start"')
                    csrf = re.search(r'name="csrf" value="([a-f0-9]{64})"', waiting_html).group(1)
                    before_cancel = subprocess.check_output([str(cli), "inspect"], cwd=project, env=env, text=True)
                    def cancel(value):
                        return client.open(urllib.request.Request(url + "continue",
                            data=urllib.parse.urlencode({"action": "cancel", "csrf": value}).encode(),
                            headers={"Origin": url.rstrip("/")}), timeout=10)
                    try:
                        with cancel("invalid"):
                            raise RuntimeError("Invalid CSRF unexpectedly accepted")
                    except urllib.error.HTTPError as error:
                        if error.code != 403:
                            raise
                    after_invalid = subprocess.check_output([str(cli), "inspect"], cwd=project, env=env, text=True)
                    if before_cancel != after_invalid:
                        raise RuntimeError("Invalid CSRF appended attributable trace events")
                    with cancel(csrf) as cancelled:
                        if cancelled.status != 200 or "Sign-in cancelled" not in cancelled.read().decode():
                            raise RuntimeError("Mock cancel failed")
                    trace = subprocess.check_output([str(cli), "inspect"], cwd=project, env=env, text=True)
                    cancelled_ids = ids("journey cancel", "cancelled")
                    if len(cancelled_ids) != 1 or cancelled_ids & auth or not cancelled_ids <= ids("external provider start", "waiting") or csrf in trace:
                        raise RuntimeError("Cancelled mock journey not safely separated")
                    print("Mock journey cancellation verified; invalid CSRF left the trace unchanged.")
                    live_check('data-node="provider-cancelled" data-observed="true"')
                    print("Live Inspector: one browser tab automatically refreshed from empty to verified exchange, waiting and cancellation.")

                if not resumed:
                    op = next(iter(auth))
                    if (f"operation {op}: component 1: flow login — accepted" not in trace or
                            f"operation {op}: component 2: required check — accepted" not in trace):
                        raise RuntimeError("Developer flow components were not observed")
                    conditional = "accepted" if expected_tier == "silver" else "skipped"
                    if f"operation {op}: component 3: conditional decision — {conditional}" not in trace:
                        raise RuntimeError("Unexpected conditional flow decision")
                    if not re.search(rf"operation {op}: component 4: required check — accepted \(\d+ ms\) — policy permit", trace):
                        raise RuntimeError("Sign-in policy decision was not explained")
                    ran = f"operation {op}: component 3: conditional check — accepted" in trace
                    if ran != (conditional == "accepted"):
                        raise RuntimeError("Conditional check execution did not match decision")
                log.seek(0)
                output = log.read()
                if re.search(r"eyJ[A-Za-z0-9_-]{10,}\.|code=|code_verifier|PRIVATE KEY|access_token|id_token", output):
                    raise RuntimeError("Development server output exposed a protocol artifact")
                files = sorted((project / ".forma-preview").glob("run-*.events"))
                if not files:
                    raise RuntimeError("Missing observed Inspector trace")
                raw = files[-1].read_text()
                if any(not re.fullmatch(r"(?:[0-9]+ (authentication|external_provider_start|external_provider_poll|journey_cancel|journey_expire|authorization_redirect|pre_sign_enrichment|token_exchange) (accepted|rejected|returned|waiting|cancelled|expired) [0-9]+|link [0-9]+ [0-9]+|flow [0-9]+ login(?::[A-Za-z0-9_~-]{1,40})?(?: (?:required|conditional)(?::[A-Za-z0-9_~-]{1,40})?)*|component [0-9]+ [0-9]+ (?:run|decision) (?:accepted|rejected|skipped) [0-9]+(?: (?:policy|extension)_[a-z_]+)?)", line) for line in raw.splitlines()):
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
                if (view.count("<details>") != sum(not line.startswith(("link ", "flow ")) for line in raw.splitlines()) or
                        'class="outcome rejected">rejected' not in view or
                        'class="step">pre-sign enrichment' not in view or
                        f'aria-label="Journey {links[0][0]}"' not in view or
                        not any(f'aria-label="Operation {op} · unlinked"' in view for op in replay) or
                        "default-src 'none'" not in view or "<script" in view):
                    raise RuntimeError("Visual Inspector did not render all observed safe events")
                if resumed and ('class="outcome waiting">waiting' not in view or
                                'class="outcome cancelled">cancelled' not in view or
                                'class="step">external provider poll' not in view):
                    raise RuntimeError("Visual Inspector missed waiting, resumption or cancellation")
                if ('id="view-flow" checked' not in view or
                        'aria-label="Trace view"' not in view or
                        'class="flow-split continued' not in view or
                        'data-node="exchange" data-observed="true"' not in view or
                        'data-node="unlinked-event" data-observed="true"' not in view):
                    raise RuntimeError("Visual Inspector did not render the flow as the default")
                if resumed:
                    if ('data-node="provider-approved" data-observed="true"' not in view or
                            'data-node="provider-denied" data-observed="false"' not in view or
                            'data-node="provider-cancelled" data-observed="true"' not in view or
                            'data-node="provider-expired" data-observed="false"' not in view):
                        raise RuntimeError("Flow graph misrepresented observed and unobserved mock branches")
                elif ('data-node="direct-accepted" data-observed="true"' not in view or
                      'data-node="direct-denied" data-observed="false"' not in view):
                    raise RuntimeError("Flow graph misrepresented direct login branches")
                if not resumed:
                    actual = "true" if expected_tier == "silver" else "false"
                    contrary = "false" if actual == "true" else "true"
                    if ('data-node="component-1" data-observed="true"' not in view or
                            'data-node="component-2" data-observed="true"' not in view or
                            f'data-node="component-3-run" data-observed="{actual}"' not in view or
                            f'data-node="component-3-skip" data-observed="{contrary}"' not in view):
                        raise RuntimeError("Flow graph does not match app-owned composition and conditional path")
                if not resumed:
                    expected_label = "Verify additional subject" if expected_tier == "silver" else "Additional synthetic check"
                    if '<span class="node-reason">policy permit</span>' not in view:
                        raise RuntimeError("Policy decision missing from the flow view")
                    if not all(name in view for name in ("Synthetic login", "Verify synthetic subject", expected_label, "Sign-in policy")):
                        raise RuntimeError("Developer-authored flow labels were not rendered")
                print("Flow Inspector: modeled branch and actual execution paths rendered; Trace remains available.")
                print("Visual Inspector: browser rendered the verified journey and independent replay rejection.")
                print("Inspector: observed operations, pre-sign decision and replay denial verified; fixed-schema storage only.")
                print(f"Verified signed tier {expected_tier}: startup {startup:.1f}s; browser login {warm:.1f}s")
                return startup, warm
            finally:
                for process in (live_browser, watcher):
                    if process is not None and process.poll() is None:
                        os.killpg(process.pid, signal.SIGTERM)
                        try:
                            process.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            os.killpg(process.pid, signal.SIGKILL)
                            process.wait()
                if server.poll() is None:
                    os.killpg(server.pid, signal.SIGTERM)
                    try:
                        server.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        os.killpg(server.pid, signal.SIGKILL)
                        server.wait()

    startup, warm = verify_login("gold")
    if args.clean_install:
        print(f"Cold CLI install: {cli_build:.1f}s; scaffold: {scaffold:.1f}s; "
              f"CI preflight + audit: {audit_seconds:.1f}s; "
              f"cold application build + server startup: {startup:.1f}s; browser login: {warm:.1f}s",
              flush=True)
        # Preserve the repeatable regression and lint gates; they are not
        # necessary developer commands for obtaining the first verified login.
        verify_tests()
    else:
        build_kind = "cached" if args.reuse_target else "cold target"
        print(f"CLI build: {cli_build:.1f}s; scaffold: {scaffold:.1f}s; "
              f"{build_kind} application build: {compile_seconds:.1f}s; "
              f"warm startup: {startup:.1f}s; warm browser login: {warm:.1f}s")
        print(f"Sum of measured build/scaffold/startup/browser stages: {cli_build + scaffold + compile_seconds + startup + warm:.1f}s (excludes audits, doctor, test and clippy; not human onboarding or clean-machine install).")
    print("Generated starter: independent browser verification and replay denial passed.")

    # Edit only the generated developer-owned application; no change to the runtime or browser.
    source = project / "src/main.rs"
    content = source.read_text()
    old_tier = 'const MEMBERSHIP_TIER: &str = "gold";'
    if content.count(old_tier) != 1:
        raise RuntimeError("Starter must expose exactly one editable membership tier")
    source.write_text(content.replace(old_tier, 'const MEMBERSHIP_TIER: &str = "silver";').replace('const REQUIRE_ADDITIONAL_CHECK: bool = false;', 'const REQUIRE_ADDITIONAL_CHECK: bool = true;').replace('named("Additional synthetic check")', 'named("Verify additional subject")'))
    run([str(cli), "test"], project)
    verify_login("silver")
    verify_login("gold", should_pass=False)
    print("Developer-edited claims and conditional check verified: gold/skip to silver/execute.")
    verify_login("silver", resumed=True)
    print("Resumed mock-provider OIDC journey verified end-to-end.")
    edited = source.read_text()
    active = "const ACCOUNT_ACTIVE: bool = true;"
    if edited.count(active) != 1:
        raise RuntimeError("Starter must expose exactly one editable policy fact")
    source.write_text(edited.replace(active, "const ACCOUNT_ACTIVE: bool = false;"))
    run(["cargo", "build", "--locked"], project)
    verify_login("silver", denied=True)

    # The refusal becomes a test that runs the developer's own rules, and it
    # catches the rule being removed.
    run([str(cli), "inspect", "--regression"], project)
    if "fn refused_by_account_active()" not in (project / "src/regressions.rs").read_text():
        raise RuntimeError("No regression test was written for the refusing rule")
    run([str(cli), "test"], project)
    ruled = source.read_text()
    rule = '.require_attribute("account_active", PolicyValue::Bool(true))'
    if ruled.count(rule + "?;") != 1:
        raise RuntimeError("Starter must expose exactly one attribute rule")
    source.write_text(ruled.replace(rule + "?;", ";").replace('.require_role("member")?\n        ;', '.require_role("member")?;'))
    without = subprocess.run(["cargo", "test", "--locked", "refused_by_account_active"],
                             cwd=project, env=env, capture_output=True, text=True)
    # It must compile and then fail in the generated test itself.
    if without.returncode == 0 or "refused_by_account_active ... FAILED" not in without.stdout:
        raise RuntimeError("Removing the rule did not fail the generated test:\n" + without.stdout + without.stderr)
    source.write_text(ruled)
    print("Generated rule regression test passed, and failed once the rule was removed.")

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
