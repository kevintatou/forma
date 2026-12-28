//! Source-checkout developer CLI for the synthetic preview.
use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

const HELP: &str = "Forma source preview (synthetic identities only)\n\
    forma new NAME [--sdk-path PATH]\n\
    forma new NAME --experimental-oidc\n\
    forma new NAME --experimental-oidc-runtime-path PATH\n\
    forma doctor [--experimental-oidc]\n\
    forma dev [--mock-external]\n\
    forma test\n\
    forma inspect [--ui [--watch] [--no-open]]\n\
    forma inspect --regression\n\
    Run dev, test and inspect from the generated project directory.";

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.as_bytes()[0].is_ascii_lowercase()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && name != "forma"
        && name != "test"
        && !matches!(name, "build" | "deps" | "examples" | "incremental")
}

fn write_new(path: &Path, contents: &str) -> Result<()> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?
        .write_all(contents.as_bytes())?;
    Ok(())
}

fn cargo_launch_error(error: std::io::Error) -> String {
    format!("could not start Cargo: {error}; check PATH and run `forma doctor`")
}

fn cargo(project: &Path, arguments: &[&str]) -> Result<()> {
    let status = Command::new("cargo")
        .current_dir(project)
        .args(arguments)
        .status()
        .map_err(cargo_launch_error)?;
    if !status.success() {
        return Err("Cargo command failed; see diagnostics above".into());
    }
    Ok(())
}

fn scaffold(name: &str, sdk: &Path, runtime: Option<&Path>) -> Result<()> {
    if !valid_name(name) {
        return Err(
            "use a lowercase project name with letters, digits and hyphens (avoid forma, test, build, deps, examples and incremental)"
                .into(),
        );
    }
    let sdk = sdk.canonicalize()?;
    if !sdk.join("Cargo.toml").is_file() || !sdk.join("src/lib.rs").is_file() {
        return Err("SDK path must point at the Forma SDK crate (crates/forma)".into());
    }
    let sdk = sdk.to_str().ok_or("SDK path must be UTF-8")?;
    if sdk.chars().any(char::is_control) {
        return Err("SDK path contains control characters".into());
    }
    let sdk = sdk.replace('\\', "\\\\").replace('"', "\\\"");
    let runtime = runtime
        .map(|path| -> Result<String> {
            let path = path.canonicalize()?;
            if !path.join("Cargo.toml").is_file() || !path.join("src/lib.rs").is_file() {
                return Err(
                    "runtime path must point to the isolated native OIDC bridge crate".into(),
                );
            }
            let path = path.to_str().ok_or("runtime path must be UTF-8")?;
            if path.chars().any(char::is_control) {
                return Err("runtime path contains control characters".into());
            }
            Ok(path.replace('\\', "\\\\").replace('"', "\\\""))
        })
        .transpose()?;
    let project = Path::new(name);
    // Never overwrite or merge into an existing directory, including symlinks.
    fs::create_dir(project)?;
    fs::create_dir(project.join("src"))?;
    let runtime_line = runtime
        .as_ref()
        .map(|path| {
            format!(
                "forma-native-authkestra-bridge = {{ path = \"{path}\", version = \"=0.0.0\" }}\n"
            )
        })
        .unwrap_or_default();
    let sample_license = if runtime.is_some() {
        "license = \"Apache-2.0\"\n"
    } else {
        ""
    };
    let manifest = format!(
        "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n{sample_license}publish = false\n\n[workspace]\n\n[dependencies]\nforma = {{ path = \"{sdk}\", version = \"=0.1.0\" }}\n{runtime_line}\n[lints.rust]\nunsafe_code = \"forbid\"\n"
    );
    write_new(&project.join("Cargo.toml"), &manifest)?;
    write_new(
        &project.join("src/main.rs"),
        if runtime.is_some() {
            include_str!("../../templates/experimental_oidc.rs")
        } else {
            include_str!("../../templates/main.rs")
        },
    )?;
    write_new(
        &project.join("rust-toolchain.toml"),
        include_str!("../../../../rust-toolchain.toml"),
    )?;
    write_new(&project.join(".gitignore"), "/target/\n/.forma-preview/\n")?;
    if runtime.is_some() {
        write_new(
            &project.join("LICENSE"),
            include_str!("../../../../LICENSE"),
        )?;
        write_new(
            &project.join("src/regressions.rs"),
            include_str!("../../templates/regressions.rs"),
        )?;
        write_new(
            &project.join(".forma-experimental-oidc"),
            "localhost synthetic OIDC experiment\n",
        )?;
        cargo(project, &["generate-lockfile"])?;
    } else {
        cargo(project, &["generate-lockfile", "--offline"])?;
    }
    println!("Created {name}. Run: cd {name} && forma dev");
    Ok(())
}

fn sdk_path() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn experimental_runtime() -> PathBuf {
    sdk_path().join("../../experiments/dependencies/authkestra-native")
}

const TOOLCHAIN: &str = include_str!("../../../../rust-toolchain.toml");

fn pinned_channel() -> &'static str {
    TOOLCHAIN
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key.trim() == "channel").then(|| value.trim().trim_matches('"'))
        })
        .expect("checked-in toolchain declares a channel")
}

fn toolchain_matches(value: &str, channel: &str) -> bool {
    value == channel
        || value
            .strip_prefix(channel)
            .is_some_and(|suffix| suffix.starts_with('-'))
}

fn executable_on_path(name: &str) -> bool {
    env::var_os("PATH").is_some_and(|path| {
        env::split_paths(&path).any(|dir| {
            let path = dir.join(name);
            let Ok(metadata) = path.metadata() else {
                return false;
            };
            if !metadata.is_file() {
                return false;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                metadata.permissions().mode() & 0o111 != 0
            }
            #[cfg(not(unix))]
            {
                true
            }
        })
    })
}

// No cargo invocation, dependency resolution, installation, or project code execution.
fn doctor(experimental: bool) -> Result<()> {
    let project = env::current_dir()?;
    let marker = project.join(".forma-experimental-oidc").is_file();
    let experimental = experimental || marker;
    println!(
        "Forma doctor — {} preview (read-only checks)",
        if experimental {
            "experimental OIDC"
        } else {
            "synthetic source"
        }
    );
    let mut failures = 0;
    let mut check = |ok: bool, label: &str, remedy: &str| {
        if ok {
            println!("[ok] {label}");
        } else {
            println!("[missing] {label}: {remedy}");
            failures += 1;
        }
    };
    check(
        cfg!(target_os = "linux") && cfg!(target_arch = "x86_64"),
        "Supported preview platform (Linux x86_64)",
        "Use the documented Linux x86_64 environment.",
    );
    let channel = pinned_channel();
    let command = format!(
        "Install the pinned toolchain manually: rustup toolchain install {channel} --profile minimal --component rustfmt --component clippy"
    );
    let rustup = executable_on_path("rustup");
    let toolchain = rustup
        && Command::new("rustup")
            .args(["toolchain", "list"])
            .output()
            .is_ok_and(|output| {
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout)
                        .lines()
                        .filter_map(|line| line.split_whitespace().next())
                        .any(|name| toolchain_matches(name, channel))
            });
    check(
        rustup,
        "rustup on PATH",
        "Install Rust using rustup and add its bin directory to PATH.",
    );
    check(
        toolchain,
        &format!("Pinned Rust toolchain {channel} installed"),
        &command,
    );
    check(
        executable_on_path("cargo"),
        "Cargo on PATH",
        "Add the Rust toolchain's bin directory to PATH.",
    );
    check(
        executable_on_path("rustc"),
        "rustc on PATH",
        "Add the Rust toolchain's bin directory to PATH.",
    );
    check(
        env::var("RUSTUP_TOOLCHAIN").map_or(true, |value| toolchain_matches(&value, channel)),
        "Rustup environment override compatible",
        "Unset RUSTUP_TOOLCHAIN or select the pinned channel.",
    );
    check(
        executable_on_path("cc"),
        "System C compiler (cc)",
        "Install the Linux build-essential tools.",
    );
    check(
        sdk_path().join("Cargo.toml").is_file() && sdk_path().join("src/lib.rs").is_file(),
        "Local Forma SDK source",
        "Reinstall the CLI from the current trusted Forma checkout.",
    );
    if experimental {
        let runtime = experimental_runtime();
        check(
            runtime.join("Cargo.toml").is_file() && runtime.join("src/lib.rs").is_file(),
            "Local experimental OIDC bridge source",
            "Restore the bridge directory or reinstall the CLI from a complete trusted checkout.",
        );
        check(
            executable_on_path("git"),
            "Git on PATH",
            "Install Git for the source checkout.",
        );
        check(
            executable_on_path("make"),
            "Make on PATH",
            "Install the Linux build-essential tools.",
        );
        check(
            executable_on_path("openssl"),
            "OpenSSL on PATH",
            "Install the OpenSSL command-line tool for local test signing keys.",
        );
        if ![
            "google-chrome",
            "google-chrome-stable",
            "chromium",
            "firefox",
        ]
        .iter()
        .any(|name| executable_on_path(name))
        {
            println!(
                "[note] No common browser detected on PATH. Open the loopback URL in an installed browser; automated smoke tests use Chrome/Chromium."
            );
        }
    }
    if marker {
        for (file, label) in [
            ("Cargo.toml", "Project manifest"),
            ("Cargo.lock", "Project lockfile"),
            ("src/main.rs", "Project entry point"),
        ] {
            check(
                project.join(file).is_file(),
                label,
                "Restore the generated project file or scaffold a new project.",
            );
        }
        check(
            fs::read_to_string(project.join("rust-toolchain.toml"))
                .is_ok_and(|value| value == TOOLCHAIN),
            "Generated project toolchain matches CLI",
            "Restore the generated rust-toolchain.toml or regenerate from the trusted checkout.",
        );
    }
    if failures > 0 {
        return Err(
            format!("{failures} prerequisite check(s) failed; see suggested fixes above").into(),
        );
    }
    println!(
        "Prerequisite checks passed. This does not build the app, verify network access, validate dependencies or establish release readiness."
    );
    Ok(())
}

fn run(args: &[String]) -> Result<()> {
    match args {
        [] => println!("{HELP}"),
        [command] if command == "--help" || command == "-h" => println!("{HELP}"),
        [command, name] if command == "new" => {
            scaffold(name, Path::new(env!("CARGO_MANIFEST_DIR")), None)?;
        }
        [command] if command == "doctor" => doctor(false)?,
        [command, flag] if command == "doctor" && flag == "--experimental-oidc" => doctor(true)?,
        [command, name, flag] if command == "new" && flag == "--experimental-oidc" => {
            scaffold(name, sdk_path(), Some(&experimental_runtime()))?;
        }
        [command, name, flag, sdk] if command == "new" && flag == "--sdk-path" => {
            scaffold(name, &PathBuf::from(sdk), None)?;
        }
        [command, name, flag, runtime]
            if command == "new" && flag == "--experimental-oidc-runtime-path" =>
        {
            scaffold(
                name,
                Path::new(env!("CARGO_MANIFEST_DIR")),
                Some(Path::new(runtime)),
            )?;
        }
        [command, flag, rest @ ..]
            if command == "inspect"
                && flag == "--ui"
                && (rest.is_empty()
                    || rest == ["--no-open"]
                    || rest == ["--watch"]
                    || rest == ["--watch", "--no-open"]
                    || rest == ["--no-open", "--watch"]) =>
        {
            let project = env::current_dir()?;
            if !project.join("Cargo.toml").is_file()
                || !project.join("Cargo.lock").is_file()
                || !project.join(".forma-experimental-oidc").is_file()
            {
                return Err(
                    "visual Inspector requires a generated experimental OIDC project".into(),
                );
            }
            let watch = rest.iter().any(|arg| arg == "--watch");
            let live = if watch {
                Some(forma::preview_inspector::LiveInspector::start(&project)?)
            } else {
                None
            };
            let path = match &live {
                Some(live) => live.path().to_path_buf(),
                None => forma::preview_inspector::inspect_ui(&project)?,
            };
            println!("{}", path.display());
            if !rest.iter().any(|arg| arg == "--no-open") {
                let opener = if cfg!(target_os = "macos") {
                    "open"
                } else {
                    "xdg-open"
                };
                if !Command::new(opener)
                    .arg(&path)
                    .status()
                    .is_ok_and(|status| status.success())
                {
                    eprintln!("Open the private Inspector path in your browser.");
                }
            }
            if let Some(live) = live {
                eprintln!(
                    "Watching local preview events. Ctrl-C to stop; the page then retains its last check time."
                );
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(1));
                    live.refresh()?;
                }
            }
        }
        [command, flag] if command == "inspect" && flag == "--regression" => {
            let project = env::current_dir()?;
            if !project.join(".forma-experimental-oidc").is_file() {
                return Err("replay requires a generated experimental OIDC project".into());
            }
            let path = forma::preview_inspector::regression_test(&project)?;
            println!("{}\nRun it with: forma test", path.display());
        }
        [command, flag] if command == "dev" && flag == "--mock-external" => {
            let project = env::current_dir()?;
            if !project.join("Cargo.toml").is_file()
                || !project.join("Cargo.lock").is_file()
                || !project.join(".forma-experimental-oidc").is_file()
            {
                return Err(
                    "mock external provider requires a generated experimental OIDC project".into(),
                );
            }
            println!("Forma mock external-provider preview — localhost only, no real e-ID");
            cargo(&project, &["run", "--locked", "--", "--mock-external"])?;
        }
        [command] if matches!(command.as_str(), "dev" | "inspect" | "test") => {
            let project = env::current_dir()?;
            if !project.join("Cargo.toml").is_file() || !project.join("Cargo.lock").is_file() {
                return Err("run this command from a generated Forma project".into());
            }
            if project.join(".forma-experimental-oidc").is_file() {
                println!("Forma experimental OIDC preview — localhost only, synthetic identities");
                return match command.as_str() {
                    "dev" => cargo(&project, &["run", "--locked"]),
                    "test" => cargo(&project, &["test", "--locked"]),
                    _ => {
                        print!("{}", forma::preview_inspector::inspect(&project)?);
                        Ok(())
                    }
                };
            }
            println!("Forma synthetic source preview — no real authentication or token issuance");
            match command.as_str() {
                "dev" => cargo(&project, &["run", "--offline", "--locked"])?,
                "test" => cargo(&project, &["test", "--offline", "--locked"])?,
                _ => cargo(
                    &project,
                    &["run", "--offline", "--locked", "--", "--inspect"],
                )?,
            }
        }
        _ => return Err(format!("invalid arguments\n{HELP}").into()),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(&env::args().skip(1).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("forma: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{pinned_channel, toolchain_matches, valid_name};

    #[test]
    fn missing_cargo_suggests_diagnostics() {
        let error = std::io::Error::from(std::io::ErrorKind::NotFound);
        let message = super::cargo_launch_error(error);
        assert!(message.contains("Cargo"));
        assert!(message.contains("PATH"));
        assert!(message.contains("forma doctor"));
    }

    #[test]
    fn pinned_toolchain_match_is_exact_or_host_qualified() {
        let channel = pinned_channel();
        assert!(channel.chars().all(|c| c.is_ascii_digit() || c == '.'));
        assert!(toolchain_matches(channel, channel));
        assert!(toolchain_matches(
            &format!("{channel}-x86_64-unknown-linux-gnu"),
            channel
        ));
        assert!(!toolchain_matches(&format!("{channel}0"), channel));
        assert!(!toolchain_matches("stable", channel));
    }

    #[test]
    fn project_names_reject_paths_and_reserved_names() {
        for name in ["", "../oops", "a/b", "A", "1a", "forma", "test", "--flag"] {
            assert!(!valid_name(name));
        }
        for name in ["build", "deps", "examples", "incremental"] {
            assert!(!valid_name(name));
        }
        assert!(valid_name("build-service"));
        assert!(valid_name("my-identity-app"));
    }
}
