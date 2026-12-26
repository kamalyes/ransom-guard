//! 应急解密：--rescue-inspect / -decrypt / -scan / -indicators

#[allow(unused_imports)]
use super::*;

/// 命令行：C3RB3R / .L0CK3D 副本 588 字节 EOF 尾部布局检查
pub(crate) fn run_rescue_inspect(path: Option<&str>, json: bool) -> i32 {
    let Some(path) = path else {
        eprintln!("用法: ransom-guard --rescue-inspect <密文副本> [--json]");
        return 2;
    };
    match rescue::inspect_copy(std::path::Path::new(path)) {
        Ok(r) => {
            if json {
                return print_json_or_fail(&r.to_json(), "布局检查结果");
            }
            println!(
                "rescue inspect path={} layout=reviewed-588-byte-EOF marker={} mode={}({}) original_size={} encrypted_bytes={} ranges={}",
                r.path.display(),
                r.marker,
                r.mode,
                r.mode_label(),
                r.original_size,
                r.expected_encrypted_bytes,
                r.encrypted_ranges.len()
            );
            for seg in &r.encrypted_ranges {
                println!("[区间] offset={} length={}", seg.offset, seg.length);
            }
            println!("footer_sha256={}", r.footer_sha256);
            println!("{}", r.validation);
            0
        }
        Err(e) => {
            eprintln!("布局检查失败: {e}");
            1
        }
    }
}

/// 命令行：严格副本解密（独占输出、会话标记绑定、可选已知原件 SHA-256 验证）
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_rescue_decrypt(
    copy_root: Option<&str>,
    input_copy: Option<&str>,
    master_file: Option<&str>,
    output: Option<&str>,
    marker: Option<&str>,
    expected_sha: Option<&str>,
    json: bool,
) -> i32 {
    let (Some(copy_root), Some(input_copy), Some(master_file), Some(output), Some(marker)) =
        (copy_root, input_copy, master_file, output, marker)
    else {
        eprintln!(
            "用法: ransom-guard --rescue-decrypt --copy-root <副本根目录> --input-copy <密文副本> --master-file <48字节主材料> --output <新文件> --marker <8位十六进制> [--expected-sha256 <64位十六进制>] [--json]"
        );
        return 2;
    };
    let expected_marker = match rescue::footer::parse_marker(marker) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let req = rescue::DecryptRequest {
        copy_root: std::path::Path::new(copy_root),
        input_copy: std::path::Path::new(input_copy),
        master_file: std::path::Path::new(master_file),
        output: std::path::Path::new(output),
        expected_marker,
        expected_sha256: expected_sha,
    };
    match rescue::decrypt_copy(&req) {
        Ok(r) => {
            if json {
                return print_json_or_fail(&r.to_json(), "解密结果");
            }
            println!(
                "rescue decrypt input={} output={} bytes={} sha256={} mode={} percent={} blocks={} marker={}->{} verification=\"{}\"",
                r.input.display(),
                r.output.display(),
                r.bytes,
                r.sha256,
                r.mode,
                r.percent_parameter,
                r.cipher_blocks_consumed,
                r.observed_marker,
                r.expected_marker,
                r.verification
            );
            if !r.format_hint.is_empty() {
                println!("明文格式提示: {}", r.format_hint);
            }
            0
        }
        Err(e) => {
            eprintln!("副本解密失败: {e}");
            1
        }
    }
}

/// 命令行：扫描内存转储 / RAM 副本提取 C3RB3R master 与 ChaCha8 状态候选
pub(crate) fn run_rescue_scan(path: Option<&str>, out: Option<&str>, json: bool) -> i32 {
    let Some(path) = path else {
        eprintln!("用法: ransom-guard --rescue-scan <内存转储或RAM副本> [--out <候选输出目录>] [--json]");
        return 2;
    };
    let base = out.map(std::path::Path::new);
    match rescue::scan_saved_file(std::path::Path::new(path), base) {
        Ok(r) => {
            if json {
                return print_json_or_fail(&r.to_json(), "密钥候选结果");
            }
            println!(
                "rescue scan source={} bytes={} masters={} chacha8_states={}",
                r.source.display(),
                r.bytes_scanned,
                r.masters(),
                r.states()
            );
            for c in &r.candidates {
                println!("[候选] {}", c.summary());
                if !c.file.is_empty() {
                    println!("       主材料文件: {}", c.file);
                }
            }
            println!("{}", r.message);
            if let Some(p) = &r.report_path {
                println!("报告: {}", p.display());
            }
            0
        }
        Err(e) => {
            eprintln!("密钥候选扫描失败: {e}");
            1
        }
    }
}

/// 命令行：在已保存副本 / 内存转储中扫描固定攻击指示器
pub(crate) fn run_rescue_indicators(
    path: Option<&str>,
    out: Option<&str>,
    max_per_marker: usize,
    json: bool,
) -> i32 {
    let Some(path) = path else {
        eprintln!(
            "用法: ransom-guard --rescue-indicators <已保存文件> [--out <报告文件>] [--max <每标记上限>] [--json]"
        );
        return 2;
    };
    let report_path = out.map(std::path::Path::new);
    match rescue::indicators::scan_saved_file(
        std::path::Path::new(path),
        max_per_marker,
        report_path,
    ) {
        Ok(r) => {
            if json {
                return print_json_or_fail(&r.to_json(), "指示器报告");
            }
            println!(
                "rescue indicators file={} bytes={} hits={}",
                r.file.display(),
                r.bytes,
                r.hits.len()
            );
            for h in r.hits.iter().take(20) {
                if h.truncated {
                    println!("[命中] {} @ 0x{:X}（超出上限，后续省略）", h.marker, h.offset);
                } else {
                    println!("[命中] {} @ 0x{:X} | {}", h.marker, h.offset, h.context);
                }
            }
            if let Some(p) = &r.report_path {
                println!("报告（私有）: {}", p.display());
            }
            0
        }
        Err(e) => {
            eprintln!("指示器扫描失败: {e}");
            1
        }
    }
}

/// --rescue-inspect
pub(crate) fn cmd_rescue_inspect(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let rescue_inspect_mode = ctx.flags.rescue_inspect_mode.clone();
    let rescue_inspect_path = ctx.flags.rescue_inspect_path.clone();
    // --rescue-inspect <copy> [--json]：检查 C3RB3R 588 字节 EOF 尾部布局后退出
    if rescue_inspect_mode {
        std::process::exit(run_rescue_inspect(
            rescue_inspect_path.as_deref(),
            args.iter().any(|a| a == "--json"),
        ));
    }
    Ok(Flow::Continue)
}

/// --rescue-decrypt
pub(crate) fn cmd_rescue_decrypt(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let rescue_decrypt_mode = ctx.flags.rescue_decrypt_mode.clone();
    let rescue_copy_root = ctx.flags.rescue_copy_root.clone();
    let rescue_input_copy = ctx.flags.rescue_input_copy.clone();
    let rescue_master_file = ctx.flags.rescue_master_file.clone();
    let rescue_output = ctx.flags.rescue_output.clone();
    let rescue_marker = ctx.flags.rescue_marker.clone();
    let rescue_expected_sha = ctx.flags.rescue_expected_sha.clone();
    // --rescue-decrypt ...：严格解密 C3RB3R 副本后退出
    if rescue_decrypt_mode {
        std::process::exit(run_rescue_decrypt(
            rescue_copy_root.as_deref(),
            rescue_input_copy.as_deref(),
            rescue_master_file.as_deref(),
            rescue_output.as_deref(),
            rescue_marker.as_deref(),
            rescue_expected_sha.as_deref(),
            args.iter().any(|a| a == "--json"),
        ));
    }
    Ok(Flow::Continue)
}

/// --rescue-scan
pub(crate) fn cmd_rescue_scan(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let rescue_scan_mode = ctx.flags.rescue_scan_mode.clone();
    let rescue_scan_path = ctx.flags.rescue_scan_path.clone();
    let rescue_out_base = ctx.flags.rescue_out_base.clone();
    // --rescue-scan <dump> [--out 目录] [--json]：提取内存 / 转储里的 C3RB3R 密钥候选
    if rescue_scan_mode {
        std::process::exit(run_rescue_scan(
            rescue_scan_path.as_deref(),
            rescue_out_base.as_deref(),
            args.iter().any(|a| a == "--json"),
        ));
    }
    Ok(Flow::Continue)
}

/// --rescue-indicators
pub(crate) fn cmd_rescue_indicators(ctx: &Ctx) -> AppResult<Flow> {
    let args = &ctx.args;
    let rescue_out_base = ctx.flags.rescue_out_base.clone();
    let rescue_indicators_mode = ctx.flags.rescue_indicators_mode.clone();
    let rescue_indicators_path = ctx.flags.rescue_indicators_path.clone();
    let rescue_max_per_marker = ctx.flags.rescue_max_per_marker.clone();
    // --rescue-indicators <file> [--out 报告] [--max N] [--json]：扫描固定攻击指示器
    if rescue_indicators_mode {
        std::process::exit(run_rescue_indicators(
            rescue_indicators_path.as_deref(),
            rescue_out_base.as_deref(),
            rescue_max_per_marker,
            args.iter().any(|a| a == "--json"),
        ));
    }
    Ok(Flow::Continue)
}
