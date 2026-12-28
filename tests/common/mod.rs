use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// Resolves (and lazily builds once if missing or stale) the example test
/// fixture binary (`examples/fixture.rs`) for the active Cargo profile and
/// target triple. Keeping the fixture as an `[[example]]` ensures release
/// binaries and `cargo install` ship only `mcp-stdio-supervisor`.
pub fn fixture_bin() -> PathBuf {
    static FIXTURE_PATH: OnceLock<PathBuf> = OnceLock::new();
    FIXTURE_PATH
        .get_or_init(|| {
            // `CARGO_BIN_EXE_*` always points to the final artifact directory
            // (`<target_dir>[/<triple>]/<profile>/mcp-stdio-supervisor`), even on
            // Cargo 1.98+ where integration test binaries live in a separate build-dir.
            let supervisor_bin = PathBuf::from(env!("CARGO_BIN_EXE_mcp-stdio-supervisor"));
            let profile_dir = supervisor_bin
                .parent()
                .expect("resolve cargo profile directory from supervisor binary");
            let bin_name = format!(
                "mcp-stdio-supervisor-fixture{}",
                std::env::consts::EXE_SUFFIX
            );
            let fixture_path = profile_dir.join("examples").join(&bin_name);
            let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            let fixture_src = manifest_dir.join("examples").join("fixture.rs");

            let needs_build = match (
                std::fs::metadata(&fixture_path),
                std::fs::metadata(&fixture_src),
            ) {
                (Ok(bin_meta), Ok(src_meta)) => match (bin_meta.modified(), src_meta.modified()) {
                    (Ok(bin_time), Ok(src_time)) => src_time > bin_time,
                    _ => false,
                },
                (Ok(_), Err(_)) => false,
                (Err(_), _) => true,
            };

            if needs_build {
                let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
                let mut cmd = Command::new(cargo);
                cmd.current_dir(&manifest_dir)
                    .arg("build")
                    .arg("--quiet")
                    .arg("--example")
                    .arg("mcp-stdio-supervisor-fixture");

                if profile_dir.file_name().and_then(|s| s.to_str()) == Some("release") {
                    cmd.arg("--release");
                }
                if let Some(triple_dir) = profile_dir.parent() {
                    let is_triple_subdir = !is_target_root(triple_dir)
                        && triple_dir.parent().is_some_and(is_target_root);
                    if is_triple_subdir && let Some(triple) = triple_dir.file_name() {
                        cmd.arg("--target").arg(triple);
                    }
                }
                let status = cmd
                    .status()
                    .expect("spawn cargo build --example mcp-stdio-supervisor-fixture");
                assert!(
                    status.success(),
                    "failed to build mcp-stdio-supervisor-fixture example ({status})"
                );
            }
            assert!(
                fixture_path.is_file(),
                "fixture example binary missing at {}",
                fixture_path.display()
            );
            fixture_path
        })
        .clone()
}

fn is_target_root(dir: &Path) -> bool {
    dir.join("CACHEDIR.TAG").exists() || dir.join(".rustc_info.json").exists()
}
