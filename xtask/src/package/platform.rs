//! macOS and Windows runtime manifests. On macOS llama.cpp is linked statically, so the
//! executable may depend only on operating-system libraries. Windows packages carry, next
//! to the executable, llama.cpp's DLLs with its runtime-loaded backend modules (CPU variants
//! and Vulkan) and the Visual C++ runtime; the Vulkan runtime comes with the GPU driver.
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

/// Windows API and UCRT libraries that supported Windows 10/11 installations provide.
const WINDOWS_SYSTEM: &[&str] = &[
    "advapi32.dll",
    "avrt.dll",
    "bcrypt.dll",
    "bcryptprimitives.dll",
    "cfgmgr32.dll",
    "combase.dll",
    "crypt32.dll",
    "cryptbase.dll",
    "cryptnet.dll",
    "dbghelp.dll",
    "dnsapi.dll",
    "gdi32.dll",
    "iphlpapi.dll",
    "kernel32.dll",
    "msvcrt.dll",
    "ncrypt.dll",
    "netapi32.dll",
    "normaliz.dll",
    "ntdll.dll",
    "ole32.dll",
    "oleaut32.dll",
    "powrprof.dll",
    "propsys.dll",
    "psapi.dll",
    "rpcrt4.dll",
    "secur32.dll",
    "setupapi.dll",
    "shell32.dll",
    "shlwapi.dll",
    "ucrtbase.dll",
    "user32.dll",
    "userenv.dll",
    "version.dll",
    "winhttp.dll",
    "wininet.dll",
    "winmm.dll",
    "wintrust.dll",
    "wldap32.dll",
    "ws2_32.dll",
];
const VC_REDIST_NOTICE: &str = "Microsoft Visual C++ Redistributable for Visual Studio 2022 (x64), app-local deployment.
Copyright Microsoft Corporation. All rights reserved.
Redistribution by the licensed build producer is subject to the Microsoft Visual Studio license terms and its Distributable Code list:
https://learn.microsoft.com/visualstudio/releases/2022/redistribution
https://learn.microsoft.com/cpp/windows/redistributing-visual-cpp-files
Only the release VC143.CRT files required by this package are included. Microsoft Windows UCRT/API DLLs are supplied by the operating system.
";

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}
fn run(program: &str, args: &[&OsStr]) -> io::Result<String> {
    let result = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .env("VSLANG", "1033")
        .env_remove("DYLD_LIBRARY_PATH")
        .env_remove("DYLD_FALLBACK_LIBRARY_PATH")
        .env_remove("DYLD_INSERT_LIBRARIES")
        .output()?;
    if !result.status.success() {
        return Err(invalid(format!(
            "{program} failed: {}",
            String::from_utf8_lossy(&result.stderr).trim()
        )));
    }
    String::from_utf8(result.stdout).map_err(io::Error::other)
}
fn sha256(path: &Path) -> io::Result<String> {
    Ok(format!("{:x}", Sha256::digest(fs::read(path)?)))
}

/// Mach-O dependencies listed by `otool -L`; the first line names the file itself.
fn macos_dependencies(file: &Path) -> io::Result<Vec<String>> {
    run("otool", &["-L".as_ref(), file.as_os_str()])?
        .lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            line.trim()
                .split_once(" (compatibility version ")
                .map(|(name, _)| name.to_owned())
                .ok_or_else(|| invalid(format!("unrecognized Mach-O dependency: {line}")))
        })
        .collect()
}

/// PE imports listed by `dumpbin /dependents`, lowercased.
fn windows_dependencies(file: &Path) -> io::Result<Vec<String>> {
    if !run(
        "dumpbin",
        &["/nologo".as_ref(), "/headers".as_ref(), file.as_os_str()],
    )?
    .contains("8664 machine (x64)")
    {
        return Err(invalid("release PE must target x64"));
    }
    let listing = run(
        "dumpbin",
        &["/nologo".as_ref(), "/dependents".as_ref(), file.as_os_str()],
    )?;
    Ok(listing
        .lines()
        .map(str::trim)
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            (lower.ends_with(".dll") || lower.ends_with(".drv"))
                && line
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        })
        .map(str::to_ascii_lowercase)
        .collect())
}
/// llama.cpp's DLLs: `llama.dll`, `ggml.dll`, `ggml-base.dll` and the backend modules
/// `ggml-<backend>[-<variant>].dll`.
fn engine_dll(name: &str) -> bool {
    name == "llama.dll"
        || name
            .strip_prefix("ggml")
            .and_then(|rest| rest.strip_suffix(".dll"))
            .is_some_and(|rest| {
                rest.is_empty()
                    || rest.strip_prefix('-').is_some_and(|parts| {
                        parts.split('-').all(|part| {
                            !part.is_empty()
                                && part.bytes().all(|b| {
                                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'
                                })
                        })
                    })
            })
}
/// The Vulkan loader, installed with GPU drivers; only the Vulkan backend module imports it.
const VULKAN_LOADER: &str = "vulkan-1.dll";
fn vc_runtime(name: &str) -> bool {
    let stem = name.strip_suffix(".dll").unwrap_or(name);
    matches!(
        stem,
        "vcruntime140"
            | "vcruntime140_1"
            | "msvcp140"
            | "msvcp140_1"
            | "msvcp140_2"
            | "msvcp140_atomic_wait"
            | "msvcp140_codecvt_ids"
            | "concrt140"
    )
}

/// Check the staged executable's dependencies and write the platform manifest.
pub(super) fn prepare(
    root: &Path,
    platform: &str,
    executable: &str,
    runtime: &super::notices::RuntimeInputs,
) -> io::Result<Vec<PathBuf>> {
    let binary = root.join(executable);
    let mut host = BTreeSet::new();
    let mut libraries = Vec::new();
    let mut assets = Vec::new();
    let manifest = match platform {
        "darwin-arm64" => {
            if run("lipo", &["-archs".as_ref(), binary.as_os_str()])?.trim() != "arm64" {
                return Err(invalid("release Mach-O must target arm64 only"));
            }
            for dependency in macos_dependencies(&binary)? {
                if !dependency.starts_with("/usr/lib/")
                    && !dependency.starts_with("/System/Library/")
                {
                    return Err(invalid(format!(
                        "unsupported macOS runtime dependency: {dependency}"
                    )));
                }
                host.insert(dependency);
            }
            "macos-libraries.json"
        }
        "windows-amd64" => {
            let crt = std::env::var_os("VCToolsRedistDir")
                .map(|root| PathBuf::from(root).join("x64").join("Microsoft.VC143.CRT"));
            let mut pending = windows_dependencies(&binary)?;
            if pending.iter().any(|name| name == VULKAN_LOADER) {
                return Err(invalid(
                    "the Broker executable must not import the Vulkan loader",
                ));
            }
            let mut retained = BTreeSet::new();
            // Nothing imports the runtime-loaded backends; they ship explicitly.
            for module in &runtime.backends {
                let name = module
                    .file_name()
                    .and_then(OsStr::to_str)
                    .map(str::to_ascii_lowercase)
                    .unwrap_or_default();
                if !engine_dll(&name) || !retained.insert(name.clone()) {
                    return Err(invalid(format!(
                        "unexpected llama.cpp backend module: {name}"
                    )));
                }
                let target = root.join(&name);
                fs::copy(module, &target)?;
                pending.extend(windows_dependencies(&target)?);
                libraries.push(json!({"name": name, "file": name, "sha256": sha256(&target)?}));
                assets.push(PathBuf::from(&name));
            }
            while let Some(dependency) = pending.pop() {
                if WINDOWS_SYSTEM.contains(&dependency.as_str())
                    || dependency.starts_with("api-ms-win-")
                    || dependency.starts_with("ext-ms-win-")
                    || dependency == VULKAN_LOADER
                {
                    host.insert(dependency);
                } else if engine_dll(&dependency) {
                    if !retained.insert(dependency.clone()) {
                        continue;
                    }
                    let source = runtime
                        .search
                        .iter()
                        .map(|dir| dir.join(&dependency))
                        .find(|path| path.is_file())
                        .ok_or_else(|| {
                            invalid(format!(
                                "llama.cpp DLL {dependency} is outside the selected Cargo build; supply --cargo-artifacts"
                            ))
                        })?;
                    let target = root.join(&dependency);
                    fs::copy(source, &target)?;
                    pending.extend(windows_dependencies(&target)?);
                    libraries.push(
                        json!({"name": dependency, "file": dependency, "sha256": sha256(&target)?}),
                    );
                    assets.push(PathBuf::from(&dependency));
                } else if vc_runtime(&dependency) {
                    if !retained.insert(dependency.clone()) {
                        continue;
                    }
                    let crt = crt.as_ref().ok_or_else(|| {
                        invalid(
                            "the Visual C++ runtime needs VCToolsRedistDir (a VS developer shell)",
                        )
                    })?;
                    let target = root.join(&dependency);
                    fs::copy(crt.join(&dependency), &target)?;
                    pending.extend(windows_dependencies(&target)?);
                    libraries.push(
                        json!({"name": dependency, "file": dependency, "sha256": sha256(&target)?}),
                    );
                    assets.push(PathBuf::from(&dependency));
                } else {
                    return Err(invalid(format!(
                        "unsupported Windows runtime dependency: {dependency}"
                    )));
                }
            }
            if !libraries.is_empty() {
                let notice = PathBuf::from(
                    "graphit-runtime/broker/licenses/windows-amd64/Microsoft-VC-REDIST-NOTICE.txt",
                );
                fs::create_dir_all(root.join(notice.parent().unwrap()))?;
                fs::write(root.join(&notice), VC_REDIST_NOTICE)?;
                assets.push(notice);
            }
            "windows-libraries.json"
        }
        _ => return Err(invalid("no platform runtime manifest for this platform")),
    };
    libraries.sort_by(|a, b| a["file"].as_str().cmp(&b["file"].as_str()));
    let manifest = PathBuf::from("graphit-runtime/broker").join(manifest);
    fs::create_dir_all(root.join(manifest.parent().unwrap()))?;
    fs::write(
        root.join(&manifest),
        serde_json::to_vec_pretty(&json!({
            "platform": platform,
            "host_libraries": host,
            "libraries": libraries,
            "executables": [{"file": executable, "sha256": sha256(&binary)?}],
        }))?,
    )?;
    assets.push(manifest);
    Ok(assets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_dlls_are_named_by_llama_cpp() {
        for name in [
            "llama.dll",
            "ggml.dll",
            "ggml-base.dll",
            "ggml-vulkan.dll",
            "ggml-cpu-x64.dll",
            "ggml-cpu-alderlake.dll",
        ] {
            assert!(engine_dll(name), "{name}");
        }
        for name in [
            "ggml-.dll",
            "ggml-cpu-.dll",
            "llama2.dll",
            "vulkan-1.dll",
            "ggml-cpu.so",
        ] {
            assert!(!engine_dll(name), "{name}");
        }
    }

    #[test]
    fn only_the_visual_cpp_runtime_is_carried_app_local() {
        for name in [
            "vcruntime140.dll",
            "vcruntime140_1.dll",
            "msvcp140.dll",
            "concrt140.dll",
        ] {
            assert!(vc_runtime(name), "{name}");
        }
        for name in [
            "vcruntime140d.dll",
            "msvcr120.dll",
            "ucrtbase.dll",
            "libssl-3-x64.dll",
        ] {
            assert!(!vc_runtime(name), "{name}");
        }
    }
}
