use std::path::{Path, PathBuf};
use std::process::Command;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 优先使用 vendored protoc，避免构建机依赖外部 PATH
    if let Ok(protoc) = protoc_bin_vendored::protoc_bin_path() {
        std::env::set_var("PROTOC", protoc);
    }

    let out_dir = PathBuf::from(std::env::var("OUT_DIR")?);
    let descriptor_path = out_dir.join("ransomguard_descriptor.bin");
    let protos = [
        "proto/common.proto",
        "proto/agent.proto",
        "proto/control.proto",
    ];
    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .file_descriptor_set_path(&descriptor_path)
        .compile_protos(&protos, &["proto"])?;

    let descriptor_bytes = std::fs::read(&descriptor_path)?;
    pbjson_build::Builder::new()
        .register_descriptors(&descriptor_bytes)?
        .build(&[".ransomguard.api"])?;

    for p in protos {
        println!("cargo:rerun-if-changed={p}");
    }
    println!("cargo:rerun-if-changed=build.rs");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        compile_windows_resources(&out_dir)?;
    }
    Ok(())
}

/// 编译 Windows 资源（图标、Manifest、版本信息）并链接到所有可执行文件
fn compile_windows_resources(out_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let assets_dir = manifest_dir.join("assets").join("windows");
    for name in [
        "ransom-guard.rc",
        "ransom-guard.exe.manifest",
        "ransom-guard.ico",
    ] {
        println!("cargo:rerun-if-changed={}", assets_dir.join(name).display());
    }

    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH")?;
    if target_env == "msvc" {
        // 静态 CRT 库不带 PDB，忽略 LNK4099 调试信息提示
        println!("cargo:rustc-link-arg-bins=/ignore:4099");
    }

    if target_env == "gnu" {
        let windres = find_tool("WINDRES", &["x86_64-w64-mingw32-windres", "windres"])
            .ok_or("未找到 windres，无法编译 Windows 资源文件（请安装 mingw-w64 或设置 WINDRES）")?;
        let out_obj = compile_with_windres(&windres, &assets_dir, out_dir)?;
        println!("cargo:rustc-link-arg-bins={}", out_obj.display());
        return Ok(());
    }

    let machine = match target_arch.as_str() {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        "x86" => "x86",
        other => return Err(format!("不支持的 Windows 架构: {other}").into()),
    };

    if let (Some(rc_compiler), Some(cvtres)) = (
        find_tool("RC", &["llvm-rc", "rc"]),
        find_tool("CVTRES", &["llvm-cvtres", "cvtres"]),
    ) {
        let res_path = out_dir.join("ransom_guard_resource.res");
        let obj_path = out_dir.join("ransom_guard_resource.obj");

        let rc_out = Command::new(&rc_compiler)
            .current_dir(&assets_dir)
            .arg("/fo")
            .arg(&res_path)
            .arg("ransom-guard.rc")
            .output()?;
        if !rc_out.status.success() {
            return Err(format!(
                "资源编译器 {} 失败: {}",
                rc_compiler.display(),
                String::from_utf8_lossy(&rc_out.stderr)
            )
            .into());
        }

        let cvt_out = Command::new(&cvtres)
            .arg("/nologo")
            .arg(format!("/machine:{machine}"))
            .arg(format!("/out:{}", obj_path.display()))
            .arg(&res_path)
            .output()?;
        if !cvt_out.status.success() {
            return Err(format!(
                "cvtres {} 失败: {}",
                cvtres.display(),
                String::from_utf8_lossy(&cvt_out.stderr)
            )
            .into());
        }

        println!("cargo:rustc-link-arg-bins={}", obj_path.display());
        return Ok(());
    }

    // 交叉编译环境没有 rc.exe / llvm-rc 时，用 windres 生成同架构 COFF 资源对象
    let windres = find_tool("WINDRES", &["x86_64-w64-mingw32-windres", "windres"]).ok_or(
        "未找到 Windows 资源编译器（rc.exe / llvm-rc / windres），请安装 LLVM 或 mingw-w64，或设置 RC / WINDRES",
    )?;
    let out_obj = compile_with_windres(&windres, &assets_dir, out_dir)?;
    println!("cargo:rustc-link-arg-bins={}", out_obj.display());
    Ok(())
}

fn compile_with_windres(
    windres: &Path,
    assets_dir: &Path,
    out_dir: &Path,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let out_obj = out_dir.join("ransom_guard_resource.o");
    let output = Command::new(windres)
        .current_dir(assets_dir)
        .arg("--input")
        .arg("ransom-guard.rc")
        .arg("--output")
        .arg(&out_obj)
        .arg("--output-format=coff")
        .arg("--include-dir")
        .arg(".")
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "windres 编译资源失败: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(out_obj)
}

fn find_tool(env_key: &str, names: &[&str]) -> Option<PathBuf> {
    if let Some(value) = std::env::var_os(env_key) {
        let path = PathBuf::from(value);
        if path.is_file() {
            return Some(path);
        }
    }
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    for extra in [
        "/opt/homebrew/opt/llvm/bin",
        "/usr/local/opt/llvm/bin",
        "/opt/homebrew/opt/mingw-w64/bin",
    ] {
        let p = PathBuf::from(extra);
        if p.is_dir() {
            dirs.push(p);
        }
    }
    for name in names {
        for dir in &dirs {
            let direct = dir.join(name);
            if direct.is_file() {
                return Some(direct);
            }
            if !name.ends_with(".exe") {
                let with_exe = dir.join(format!("{name}.exe"));
                if with_exe.is_file() {
                    return Some(with_exe);
                }
            }
        }
    }
    None
}
