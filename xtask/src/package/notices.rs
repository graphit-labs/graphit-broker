//! Notices from the exact native dependency selected by Cargo.
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

pub(super) struct NativeSource {
    pub(super) notices: Vec<PathBuf>,
    pub(super) engine_package_id: String,
}

pub(super) fn collect(root: &Path) -> io::Result<NativeSource> {
    let output = Command::new("cargo")
        .args([
            "metadata",
            "--locked",
            "--offline",
            "--format-version",
            "1",
            "--manifest-path",
        ])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../Cargo.toml"))
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(
            "locked Cargo metadata unavailable for native notices",
        ));
    }
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let packages = metadata["packages"]
        .as_array()
        .ok_or_else(|| io::Error::other("Cargo packages missing"))?;
    let nodes = metadata["resolve"]["nodes"]
        .as_array()
        .ok_or_else(|| io::Error::other("Cargo resolve missing"))?;
    let selected: Vec<_> = packages
        .iter()
        .filter(|pkg| {
            pkg["name"] == "llama-cpp-sys-2" && nodes.iter().any(|node| node["id"] == pkg["id"])
        })
        .collect();
    if selected.len() != 1
        || !selected[0]["source"]
            .as_str()
            .is_some_and(|s| s.starts_with("git+https://github.com/utilityai/llama-cpp-rs?rev="))
    {
        return Err(io::Error::other("expected one locked llama-cpp-rs binding"));
    }
    let manifest = Path::new(
        selected[0]["manifest_path"]
            .as_str()
            .ok_or_else(|| io::Error::other("Cargo manifest path missing"))?,
    );
    let source = manifest
        .parent()
        .ok_or_else(|| io::Error::other("Cargo manifest parent missing"))?;
    let mut entries = Vec::new();
    for (source, relative) in [
        (
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../LICENSE"),
            "graphit-runtime/licenses/broker/LICENSE",
        ),
        (
            source.join("llama.cpp/LICENSE"),
            "graphit-runtime/licenses/broker/ggml/LICENSE",
        ),
        (
            source.join("llama.cpp/licenses/LICENSE-jsonhpp"),
            "graphit-runtime/licenses/broker/ggml/licenses/LICENSE-jsonhpp",
        ),
        (
            source.join("../LICENSE-MIT"),
            "graphit-runtime/licenses/broker/ggml/LICENSE-MIT",
        ),
        (
            source.join("../LICENSE-APACHE"),
            "graphit-runtime/licenses/broker/ggml/LICENSE-APACHE",
        ),
    ] {
        let bytes = fs::read(source)?;
        if bytes.is_empty() {
            return Err(io::Error::other("missing native source notice"));
        }
        let relative = PathBuf::from(relative);
        let destination = root.join(&relative);
        fs::create_dir_all(destination.parent().unwrap())?;
        fs::write(destination, bytes)?;
        entries.push(relative);
    }
    let id = selected[0]["id"]
        .as_str()
        .ok_or_else(|| io::Error::other("Cargo package ID missing"))?
        .to_owned();
    Ok(NativeSource {
        notices: entries,
        engine_package_id: id,
    })
}

/// Explicit native outputs from the successful Cargo build, never checkout discovery.
#[derive(Default)]
pub(super) struct RuntimeInputs {
    /// The `llama-cpp-sys-2` version whose build produced the engine libraries.
    pub(super) engine_version: Option<String>,
    pub(super) engine: Option<PathBuf>,
    /// Backend modules llama.cpp loads at run time (`dynamic-backends` builds): the CPU
    /// variants and Vulkan. Nothing links them, so packages add them explicitly.
    pub(super) backends: Vec<PathBuf>,
    /// Where the engine's shared libraries are, to resolve the unpackaged executable.
    pub(super) search: Vec<PathBuf>,
}
pub(super) fn runtime_inputs(
    receipt: Option<&Path>,
    binary: &Path,
    package_id: &str,
) -> io::Result<RuntimeInputs> {
    let Some(receipt) = receipt else {
        return Ok(RuntimeInputs::default());
    };
    let messages: Vec<serde_json::Value> = fs::read_to_string(receipt)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    if !messages
        .last()
        .is_some_and(|m| m["reason"] == "build-finished" && m["success"] == true)
    {
        return Err(io::Error::other(
            "Cargo artifact stream did not finish successfully",
        ));
    }
    let binaries: Vec<_> = messages
        .iter()
        .filter(|m| {
            m["reason"] == "compiler-artifact"
                && m["target"]["name"] == "graphit-broker"
                && m["target"]["kind"] == serde_json::json!(["bin"])
                && m["executable"].is_string()
        })
        .collect();
    if binaries.len() != 1
        || fs::canonicalize(binaries[0]["executable"].as_str().unwrap())?
            != fs::canonicalize(binary)?
    {
        return Err(io::Error::other(
            "Cargo artifacts do not select the supplied Broker executable",
        ));
    }
    let builds: Vec<_> = messages
        .iter()
        .filter(|m| m["reason"] == "build-script-executed" && m["package_id"] == package_id)
        .collect();
    if builds.len() != 1 {
        return Err(io::Error::other(
            "expected one Cargo llama engine build output",
        ));
    }
    let engine = fs::canonicalize(
        builds[0]["out_dir"]
            .as_str()
            .ok_or_else(|| io::Error::other("Cargo engine output missing"))?,
    )?;
    let candidates = [engine.join("lib"), engine.join("lib64"), engine.join("bin")];
    let search = candidates.into_iter().filter(|p| p.is_dir()).collect();
    let module = if cfg!(windows) { ".dll" } else { ".so" };
    let mut backends = Vec::new();
    if let Ok(entries) = fs::read_dir(engine.join("backends")) {
        for entry in entries {
            let path = entry?.path();
            if path.is_file() && path.to_string_lossy().ends_with(module) {
                backends.push(path);
            }
        }
    }
    backends.sort();
    Ok(RuntimeInputs {
        engine_version: package_id.rsplit_once('@').map(|(_, v)| v.to_owned()),
        engine: Some(engine),
        backends,
        search,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn receipt_selects_the_supplied_binary_and_exact_engine_build() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path();
        fs::create_dir_all(root.join("engine/lib")).unwrap();
        let binary = root.join("broker");
        fs::write(&binary, "fixture").unwrap();
        let receipt = root.join("cargo.jsonl");
        let messages = vec![
            json!({"reason":"compiler-artifact", "target":{"name":"graphit-broker", "kind":["bin"]}, "executable":binary}),
            json!({"reason":"build-script-executed", "package_id":"selected-llama", "out_dir":root.join("engine"), "linked_libs":["static=llama"]}),
            json!({"reason":"build-finished", "success":true}),
        ];
        let write = |messages: &[serde_json::Value]| {
            fs::write(
                &receipt,
                messages
                    .iter()
                    .map(|v| v.to_string() + "\n")
                    .collect::<String>(),
            )
            .unwrap();
        };
        write(&messages);
        let selected = runtime_inputs(Some(&receipt), &binary, "selected-llama").unwrap();
        let engine = fs::canonicalize(root.join("engine")).unwrap();
        assert_eq!(selected.search, vec![engine.join("lib")]);
        assert_eq!(selected.engine, Some(engine.clone()));
        assert!(selected.backends.is_empty());
        // Runtime-loaded backend modules are recorded; other files are not.
        fs::create_dir_all(root.join("engine/backends")).unwrap();
        let module = if cfg!(windows) {
            "ggml-cpu-x64.dll"
        } else {
            "libggml-cpu-x64.so"
        };
        fs::write(root.join("engine/backends").join(module), "module").unwrap();
        fs::write(root.join("engine/backends/notes.txt"), "other").unwrap();
        let selected = runtime_inputs(Some(&receipt), &binary, "selected-llama").unwrap();
        assert_eq!(
            selected.backends,
            vec![engine.join("backends").join(module)]
        );
        assert!(runtime_inputs(Some(&receipt), &binary, "other-llama").is_err());
        let mut duplicate = messages.clone();
        duplicate.insert(2, messages[1].clone());
        write(&duplicate);
        assert!(runtime_inputs(Some(&receipt), &binary, "selected-llama").is_err());
        write(&messages[..2]);
        assert!(runtime_inputs(Some(&receipt), &binary, "selected-llama").is_err());
        write(&messages);
        let other = root.join("other");
        fs::write(&other, "other binary").unwrap();
        assert!(runtime_inputs(Some(&receipt), &other, "selected-llama").is_err());
        assert!(
            runtime_inputs(None, &binary, "selected-llama")
                .unwrap()
                .search
                .is_empty()
        );
    }
}
