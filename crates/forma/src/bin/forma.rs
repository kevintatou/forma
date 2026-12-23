//! Source-checkout developer CLI for the synthetic preview.
use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

const HELP: &str = "Forma source preview (synthetic identities only)\n\
    forma new NAME [--sdk-path PATH]\n\
    forma new NAME --experimental-oidc-runtime-path PATH\n\
    forma dev [--mock-external]\n\
    forma test\n\
    forma inspect [--ui [--watch] [--no-open]]\n\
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
}

fn write_new(path: &Path, contents: &str) -> Result<()> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?
        .write_all(contents.as_bytes())?;
    Ok(())
}

fn cargo(project: &Path, arguments: &[&str]) -> Result<()> {
    let status = Command::new("cargo")
        .current_dir(project)
        .args(arguments)
        .status()?;
    if !status.success() {
        return Err("Cargo command failed; see diagnostics above".into());
    }
    Ok(())
}

fn scaffold(name: &str, sdk: &Path, runtime: Option<&Path>) -> Result<()> {
    if !valid_name(name) {
        return Err(
            "use a lowercase project name with letters, digits and hyphens (not forma or test)"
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

fn run(args: &[String]) -> Result<()> {
    match args {
        [] => println!("{HELP}"),
        [command] if command == "--help" || command == "-h" => println!("{HELP}"),
        [command, name] if command == "new" => {
            scaffold(name, Path::new(env!("CARGO_MANIFEST_DIR")), None)?;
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
    use super::valid_name;

    #[test]
    fn project_names_reject_paths_and_reserved_names() {
        for name in ["", "../oops", "a/b", "A", "1a", "forma", "test", "--flag"] {
            assert!(!valid_name(name));
        }
        assert!(valid_name("my-identity-app"));
    }
}
