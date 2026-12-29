use std::env;
use std::process::{Command, ExitCode};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Profile {
    Debug,
    Release,
}

fn build_ebpf(profile: Profile) -> Result<(), String> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("xtask has no workspace parent")?;
    let ebpf_dir = root.join("qos-ebpf");
    let toolchain = env::var("EBPF_TOOLCHAIN").unwrap_or_else(|_| "nightly-2025-12-01".to_string());
    let mut cmd = Command::new("cargo");
    cmd.current_dir(&ebpf_dir)
        .env("CARGO_TARGET_DIR", ebpf_dir.join("target"))
        .env("RUSTFLAGS", "-C target-cpu=v3")
        .args([
            &format!("+{toolchain}"),
            "build",
            "--locked",
            "--config",
            "resolver.incompatible-rust-versions=\"fallback\"",
            "--target=bpfel-unknown-none",
            "-Z",
            "build-std=core",
        ]);
    if profile == Profile::Release {
        cmd.arg("--release");
    }
    let st = cmd.status().map_err(|e| format!("spawn failed: {e}"))?;
    if !st.success() {
        return Err(format!("qos-ebpf build exited with {st}"));
    }
    if profile == Profile::Release {
        let built = ebpf_dir.join("target/bpfel-unknown-none/release/qos-ebpf");
        let openwrt_dir = root.join("openwrt/campus-qos/files");
        let dest = openwrt_dir.join("qos-ebpf");
        std::fs::copy(&built, &dest)
            .map_err(|e| format!("copy {} to {}: {e}", built.display(), dest.display()))?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let profile = if args.iter().any(|a| a == "--release") {
        Profile::Release
    } else {
        Profile::Debug
    };
    let sub = args.first().map(String::as_str).unwrap_or("build-ebpf");
    let res = match sub {
        "build-ebpf" => build_ebpf(profile),
        other => Err(format!("unknown subcommand: {other}")),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask error: {e}");
            ExitCode::FAILURE
        }
    }
}
