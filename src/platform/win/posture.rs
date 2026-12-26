//! Windows 安全基线采集 / Windows security posture collection
//!
//! 低频采集（由采集服务缓存）：补丁安装情况、SMBv1/RDP/WinRM/防火墙/Defender、IIS、
//! 监听端口与常见 IOC 残留文件、凭据防盗加固项（LSA 保护 / WDigest / NLA / 脚本日志），用于漏洞与暴露面自检预警


use crate::util::text::truncate;
use crate::domain::SystemPosture;


const PS_SCRIPT: &str = r#"
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;
$OutputEncoding=[System.Text.Encoding]::UTF8;
$ErrorActionPreference='SilentlyContinue';
$os = Get-CimInstance Win32_OperatingSystem | Select-Object -First 1 Caption,Version,BuildNumber;
$hf = @(Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending);
$latest = if ($hf.Count -gt 0) { $hf[0] } else { $null };
$hid = if ($latest) { "$($latest.HotFixID)" } else { '' };
$hdate = if ($latest -and $latest.InstalledOn) { $latest.InstalledOn.ToString('yyyy-MM-dd') } else { '' };
$recent = @($hf | Where-Object { $_.InstalledOn -gt (Get-Date).AddDays(-90) }).Count;
$smb1 = $null;
try { $smb1 = [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch {}
$rdp = $null;
try { $rdp = (-not ([int](Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -ErrorAction Stop).fDenyTSConnections -eq 1)) } catch {}
$winrm = $null;
try { $winrm = ((Get-Service WinRM -ErrorAction Stop).Status -eq 'Running') } catch {}
$fw = $null;
try {
  $enabled = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object { [bool]$_.Enabled });
  if ($enabled.Count -gt 0) { $fw = ($enabled -notcontains $false) }
} catch {}
$def = $null;
try { $def = ((Get-Service WinDefend -ErrorAction Stop).Status -eq 'Running') } catch {}
# 凭据防盗加固（微软安全基线 / CIS）
function RegVal($p, $n) { try { (Get-ItemProperty -LiteralPath $p -Name $n -ErrorAction Stop).$n } catch { $null } }
$ppl = RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL';
$lsa = ($ppl -eq 1 -or $ppl -eq 2);
$wd = RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential';
$wdigest = ($wd -eq 1);
$sbl = RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging';
$pslog = ($sbl -eq 1);
$nlaVal = RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication';
$nla = if ($null -eq $nlaVal) { $null } else { ($nlaVal -eq 1) };
# 启动项劫持（Autoruns 重点位置）
$ifeo = @();
try {
  Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction Stop | ForEach-Object {
    $dbg = (Get-ItemProperty -LiteralPath $_.PSPath -Name Debugger -ErrorAction SilentlyContinue).Debugger;
    if ($dbg) { $ifeo += "$($_.PSChildName)=>$dbg" }
  }
} catch {}
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon';
$wlShell = "$(RegVal $wl 'Shell')";
$wlUserinit = "$(RegVal $wl 'Userinit')";
$ai = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows';
$appinit = if ((RegVal $ai 'LoadAppInit_DLLs') -eq 1) { "$(RegVal $ai 'AppInit_DLLs')".Trim() } else { '' };
$spe = @();
try {
  Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' -ErrorAction Stop | ForEach-Object {
    $mp = (Get-ItemProperty -LiteralPath $_.PSPath -Name MonitorProcess -ErrorAction SilentlyContinue).MonitorProcess;
    if ($mp) { $spe += "$($_.PSChildName)=>$mp" }
  }
} catch {}
# 各用户注册表根（以 SYSTEM 运行时 HKCU 不是登录用户，需逐个遍历 HKEY_USERS）
$userKeys = @();
try { $userKeys = @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction Stop | Where-Object { $_.PSChildName -notlike '*_Classes' } | ForEach-Object { "Registry::$($_.Name)" }) } catch {}
# 其它 Autoruns 驻留点：LSA 包、Netsh 帮助 DLL、AppCertDlls、BootExecute、打印监视器、各用户屏保
$extra = @();
$lsaKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa';
foreach ($pair in @(@('Authentication Packages','lsa_auth'), @('Notification Packages','lsa_notify'), @('Security Packages','lsa_security'))) {
  foreach ($v in @(RegVal $lsaKey $pair[0])) { if ("$v".Trim()) { $extra += "$($pair[1])=>$("$v".Trim())" } }
}
foreach ($pair in @(@('HKLM:\SOFTWARE\Microsoft\Netsh','netsh'), @('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls','appcert'))) {
  try { (Get-ItemProperty -LiteralPath $pair[0] -ErrorAction Stop).PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' -and "$($_.Value)".Trim() } | ForEach-Object { $extra += "$($pair[1])=>$("$($_.Value)".Trim())" } } catch {}
}
foreach ($v in @(RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'BootExecute')) { if ("$v".Trim()) { $extra += "bootexec=>$("$v".Trim())" } }
try { Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors' -ErrorAction Stop | ForEach-Object { $d = (Get-ItemProperty -LiteralPath $_.PSPath -Name Driver -ErrorAction SilentlyContinue).Driver; if ($d) { $extra += "printmon=>$d" } } } catch {}
# 各用户：屏保、Office Test 键、Outlook 文件夹主页
foreach ($u in $userKeys) {
  $scr = RegVal "$u\Control Panel\Desktop" 'SCRNSAVE.EXE'; if ($scr) { $extra += "screensaver=>$scr" }
  $ot = RegVal "$u\Software\Microsoft\Office test\Special\Perf" '(default)'; if ($ot) { $extra += "officetest=>$ot" }
  Get-ChildItem "$u\Software\Microsoft\Office\*\Outlook\WebView" -ErrorAction SilentlyContinue | ForEach-Object {
    $url = (Get-ItemProperty -LiteralPath $_.PSPath -Name URL -ErrorAction SilentlyContinue).URL;
    if ($url) { $extra += "outlook_home=>$($_.PSChildName) $url" }
  }
}
$ot = RegVal 'HKLM:\SOFTWARE\Microsoft\Office test\Special\Perf' '(default)'; if ($ot) { $extra += "officetest=>$ot" }
# 浏览器组策略强制安装的扩展（本机与各用户）
$force = @();
foreach ($b in @(@('Google\Chrome','Chrome'), @('Microsoft\Edge','Edge'), @('BraveSoftware\Brave','Brave'))) {
  foreach ($root in @('HKLM:\SOFTWARE\Policies') + @($userKeys | ForEach-Object { "$_\Software\Policies" })) {
    try { (Get-ItemProperty -LiteralPath "$root\$($b[0])\ExtensionInstallForcelist" -ErrorAction Stop).PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $force += "$($b[1])=>$($_.Value)" } } catch {}
  }
}
# Office 宏：VBAWarnings=1 即「启用所有宏」（含组策略位置）
$macro = @();
foreach ($app in 'Word','Excel','PowerPoint') {
  foreach ($root in 'HKCU:\Software\Microsoft\Office\16.0','HKCU:\Software\Policies\Microsoft\Office\16.0') {
    if ((RegVal "$root\$app\Security" 'VBAWarnings') -eq 1 -and ($macro -notcontains $app)) { $macro += $app }
  }
}
# Defender 排除项与防护状态（排除项需管理员才能读到）
$excl = @(); $rt = $null; $tamper = $null;
try {
  $mp = Get-MpPreference -ErrorAction Stop;
  foreach ($x in @($mp.ExclusionPath)) { if ($x -and $x -notlike 'N/A*') { $excl += "path:$x" } }
  foreach ($x in @($mp.ExclusionProcess)) { if ($x -and $x -notlike 'N/A*') { $excl += "process:$x" } }
  foreach ($x in @($mp.ExclusionExtension)) { if ($x -and $x -notlike 'N/A*') { $excl += "ext:$x" } }
} catch {}
try { $ms = Get-MpComputerStatus -ErrorAction Stop; $rt = [bool]$ms.RealTimeProtectionEnabled; $tamper = [bool]$ms.IsTamperProtected } catch {}
# 自动登录与访客账户
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon';
$autoUser = ''; $autoPwd = $false;
if ("$(RegVal $wl 'AutoAdminLogon')" -eq '1') {
  $autoUser = "$(RegVal $wl 'DefaultUserName')";
  $autoPwd = [bool]("$(RegVal $wl 'DefaultPassword')");
}
$guest = $null;
try { $guest = [bool](Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1).Enabled } catch {}
# 计划任务（未禁用）与 Run / RunOnce 启动项
$auto = @();
try {
  Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.State -ne 'Disabled' } | ForEach-Object {
    $t = $_;
    foreach ($a in @($t.Actions)) { if ($a.Execute) { $auto += "任务 $($t.TaskPath)$($t.TaskName)=>$($a.Execute) $($a.Arguments)".TrimEnd() } }
  }
} catch {}
foreach ($rk in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') {
  try {
    $props = Get-ItemProperty -LiteralPath $rk -ErrorAction Stop;
    foreach ($n in $props.PSObject.Properties) { if ($n.Name -notlike 'PS*') { $auto += "启动项 $(($rk -split '\\')[0] -replace ':','')\$(Split-Path $rk -Leaf)\$($n.Name)=>$($n.Value)" } }
  } catch {}
}
if ($auto.Count -gt 3000) { $auto = $auto[0..2999] }
# WMI 永久事件订阅：命令行 / 脚本消费者（无文件持久化）
$wmi = @();
try { Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -ErrorAction Stop | ForEach-Object { $wmi += "$($_.Name)=>$($_.CommandLineTemplate)$(if ($_.ExecutablePath) { ' ' + $_.ExecutablePath })" } } catch {}
try { Get-CimInstance -Namespace root/subscription -ClassName ActiveScriptEventConsumer -ErrorAction Stop | ForEach-Object { $txt = "$($_.ScriptText)$($_.ScriptFileName)"; $wmi += "$($_.Name)=>脚本 $($txt.Substring(0, [Math]::Min(300, $txt.Length)))" } } catch {}
# 系统代理（IE / WinINet，浏览器默认跟随）与默认 DNS
$is = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings';
$proxy = @();
if ((RegVal $is 'ProxyEnable') -eq 1 -and (RegVal $is 'ProxyServer')) { $proxy += "http=$(RegVal $is 'ProxyServer')" }
if (RegVal $is 'AutoConfigURL') { $proxy += "pac=$(RegVal $is 'AutoConfigURL')" }
$dns = @();
try { $dns = @(Get-DnsClientServerAddress -ErrorAction Stop | Where-Object { $_.ServerAddresses } | ForEach-Object { $_.ServerAddresses } | Select-Object -Unique) } catch {}
# 当前用户自己导入的根证书（注册表里的用户根存储只含手动导入项，系统根证书在本机存储）
$roots = @();
try {
  Get-ChildItem 'HKCU:\Software\Microsoft\SystemCertificates\Root\Certificates' -ErrorAction Stop | ForEach-Object {
    $c = Get-Item -LiteralPath "Cert:\CurrentUser\Root\$($_.PSChildName)" -ErrorAction SilentlyContinue;
    if ($c) { $roots += (($c.Subject -split ',')[0] -replace '^(CN|OU|O)=', '') }
  }
} catch {}
$iis = $false;
try { $iis = Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\inetsrv\w3wp.exe') } catch {}
$ports = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty LocalPort -Unique | Sort-Object);
$ioc = @();
$cands = @(
  (Join-Path $env:SystemRoot 'Temp\Chrome-Helper.exe'),
  (Join-Path $env:SystemRoot 'Temp\nemesis_url'),
  (Join-Path $env:SystemRoot 'Temp\demo_payload.exe'),
  (Join-Path $env:ProgramData 'SysHealth'),
  (Join-Path $env:SystemRoot 'System32\Tasks\Microsoft\Windows\SysHealth\Update')
);
foreach ($p in $cands) { if ($p -and (Test-Path -LiteralPath $p)) { $ioc += $p } }
[pscustomobject]@{
  os_name = "$($os.Caption)";
  os_version = "$($os.Version)";
  os_build = "$($os.BuildNumber)";
  last_hotfix_id = $hid;
  last_hotfix_date = $hdate;
  hotfix_recent_90d = [int]$recent;
  smb1_enabled = $smb1;
  rdp_enabled = $rdp;
  winrm_running = $winrm;
  firewall_enabled = $fw;
  defender_running = $def;
  iis_installed = [bool]$iis;
  lsa_protection = [bool]$lsa;
  wdigest_plaintext = [bool]$wdigest;
  ps_scriptblock_logging = [bool]$pslog;
  rdp_nla = $nla;
  ifeo_debuggers = @($ifeo);
  winlogon_shell = $wlShell;
  winlogon_userinit = $wlUserinit;
  appinit_dlls = $appinit;
  silent_exit_monitors = @($spe);
  autorun_extras = @($extra);
  browser_forced_extensions = @($force);
  office_macros_enabled = @($macro);
  proxy_settings = @($proxy);
  dns_servers = @($dns);
  trusted_roots = @($roots);
  defender_exclusions = @($excl);
  autostart_entries = @($auto);
  wmi_consumers = @($wmi);
  defender_realtime = $rt;
  defender_tamper_protection = $tamper;
  auto_login_user = $autoUser;
  autologon_plaintext_password = $autoPwd;
  guest_enabled = $guest;
  listening_ports = @($ports);
  ioc_paths = @($ioc)
} | ConvertTo-Json -Depth 4 -Compress
"#;

/// 采集 Windows 主机安全基线（失败时不阻塞主采集，由调用方记录自检异常）
pub fn collect_posture() -> Result<SystemPosture, String> {
    let out = crate::platform::powershell(PS_SCRIPT)?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "安全基线采集异常 (exit={}): {}",
            out.status.code().unwrap_or(-1),
            truncate(err.trim(), 200)
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("安全基线采集输出为空".into());
    }
    serde_json::from_str::<SystemPosture>(trimmed).map_err(|e| format!("解析安全基线失败: {e}"))
}

#[cfg(test)]
mod tests {
    fn reg(args: &[&str]) {
        let st = std::process::Command::new("reg").args(args).status().expect("运行 reg.exe");
        assert!(st.success(), "reg {args:?} 失败");
    }

    /// 读出注册表值的类型与数据（不存在为 None），用于测试后原样恢复
    fn reg_get(key: &str, name: &str) -> Option<(String, String)> {
        let out = std::process::Command::new("reg").args(["query", key, "/v", name]).output().ok()?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let line = text.lines().find(|l| l.trim_start().starts_with(name))?;
        let mut parts = line.split_whitespace().skip(1);
        let ty = parts.next()?.to_string();
        Some((ty, parts.collect::<Vec<_>>().join(" ")))
    }

    fn reg_restore(key: &str, name: &str, old: Option<(String, String)>) {
        match old {
            Some((ty, data)) => reg(&["add", key, "/v", name, "/t", &ty, "/d", &data, "/f"]),
            None => {
                let _ = std::process::Command::new("reg").args(["delete", key, "/v", name, "/f"]).status();
            }
        }
    }

    /// 真实创建一个 PowerShell 编码命令的计划任务和一个 WMI 命令行消费者（无触发器与绑定，不会执行），
    /// 采集应能读到并判为严重，结束后删除（Windows CI 执行，需管理员）
    #[test]
    fn detects_real_task_and_wmi_persistence() {
        reg_like(&["schtasks", "/create", "/tn", "rg-ci-probe", "/tr", "powershell.exe -w hidden -enc ZQBjAGgAbwA=", "/sc", "once", "/st", "23:59", "/f"]);
        let ps = |c: &str| {
            std::process::Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", c]).status().expect("运行 PowerShell")
        };
        let st = ps("New-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -Property @{Name='rg-ci-probe';CommandLineTemplate='powershell.exe -enc ZQBjAGgAbwA='} | Out-Null");
        let p = super::collect_posture();
        let _ = std::process::Command::new("schtasks").args(["/delete", "/tn", "rg-ci-probe", "/f"]).status();
        ps("Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -Filter \"Name='rg-ci-probe'\" | Remove-CimInstance");
        assert!(st.success(), "创建 WMI 消费者失败");
        let p = p.expect("基线采集应成功");
        let task = p.autostart_entries.iter().find(|e| e.contains("rg-ci-probe")).unwrap_or_else(|| panic!("未采到计划任务，共 {} 条", p.autostart_entries.len()));
        assert_eq!(crate::engine::detect::autostart::command_risk(task).map(|r| r.0), Some(true), "{task}");
        let wmi = p.wmi_consumers.iter().find(|e| e.starts_with("rg-ci-probe=>")).unwrap_or_else(|| panic!("未采到 WMI 消费者: {:?}", p.wmi_consumers));
        assert!(crate::engine::detect::autostart::command_risk(wmi).is_some(), "{wmi}");
        let flagged: Vec<_> = p.autostart_entries.iter().filter(|e| !e.contains("rg-ci-probe") && crate::engine::detect::autostart::command_risk(e.split_once("=>").map(|x| x.1).unwrap_or(e)).is_some()).collect();
        println!("启动项 {} 条，除探针外被判可疑: {flagged:?}", p.autostart_entries.len());
        assert!(flagged.is_empty(), "干净的 CI 机器不应有可疑启动项: {flagged:?}");
    }

    fn reg_like(cmd: &[&str]) {
        let st = std::process::Command::new(cmd[0]).args(&cmd[1..]).status().expect("运行命令");
        assert!(st.success(), "{cmd:?} 失败");
    }

    /// 真实写入自动登录与明文密码，采集应能读到，结束后恢复原值（Windows CI 执行，需管理员）
    #[test]
    fn detects_real_autologon_plaintext_password() {
        const WL: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
        let old: Vec<_> = ["AutoAdminLogon", "DefaultUserName", "DefaultPassword"].iter().map(|n| (*n, reg_get(WL, n))).collect();
        reg(&["add", WL, "/v", "AutoAdminLogon", "/t", "REG_SZ", "/d", "1", "/f"]);
        reg(&["add", WL, "/v", "DefaultUserName", "/t", "REG_SZ", "/d", "rg-ci-user", "/f"]);
        reg(&["add", WL, "/v", "DefaultPassword", "/t", "REG_SZ", "/d", "rg-ci-not-a-secret", "/f"]);
        let p = super::collect_posture();
        for (n, v) in old {
            reg_restore(WL, n, v);
        }
        let p = p.expect("基线采集应成功");
        assert_eq!(p.auto_login_user, "rg-ci-user");
        assert!(p.autologon_plaintext_password, "未采到明文密码");
        println!("访客 {:?} · Defender 实时 {:?} 防篡改 {:?} · 排除项 {:?}", p.guest_enabled, p.defender_realtime, p.defender_tamper_protection, p.defender_exclusions);
    }

    /// 真实设置一个指向公网的系统代理，采集应能读到并判为外部代理，结束后恢复原值（Windows CI 执行）
    #[test]
    fn detects_real_system_proxy() {
        const IS: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let (old_en, old_srv) = (reg_get(IS, "ProxyEnable"), reg_get(IS, "ProxyServer"));
        reg(&["add", IS, "/v", "ProxyServer", "/t", "REG_SZ", "/d", "45.33.1.2:8080", "/f"]);
        reg(&["add", IS, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"]);
        let p = super::collect_posture();
        reg_restore(IS, "ProxyEnable", old_en);
        reg_restore(IS, "ProxyServer", old_srv);
        let p = p.expect("基线采集应成功");
        assert!(p.proxy_settings.contains(&"http=45.33.1.2:8080".to_string()), "未采到代理: {:?}", p.proxy_settings);
        assert_eq!(crate::engine::detect::netconf::external_proxies(&p.proxy_settings).len(), 1);
        println!("代理 {:?} · DNS {:?} · 用户根证书 {:?}", p.proxy_settings, p.dns_servers, p.trusted_roots);
    }

    /// 真实写入一个镜像劫持项与 Word「启用所有宏」，采集应能读到，结束后删除（Windows CI 执行，需管理员）
    #[test]
    fn detects_real_ifeo_hijack_and_macro_setting() {
        const IFEO: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\rg-ci-probe.exe";
        const WORD: &str = r"HKCU\Software\Microsoft\Office\16.0\Word\Security";
        reg(&["add", IFEO, "/v", "Debugger", "/t", "REG_SZ", "/d", r"C:\Users\Public\svc.exe", "/f"]);
        reg(&["add", WORD, "/v", "VBAWarnings", "/t", "REG_DWORD", "/d", "1", "/f"]);
        // Netsh 帮助 DLL 探针：DLL 文件不存在，只有运行 netsh 时才会尝试加载
        const NETSH: &str = r"HKLM\SOFTWARE\Microsoft\Netsh";
        reg(&["add", NETSH, "/v", "rg-ci-probe", "/t", "REG_SZ", "/d", r"C:\Users\Public\rg-ci-helper.dll", "/f"]);
        // Office Test 探针（当前用户，经 HKEY_USERS 逐用户采集）：DLL 不存在，CI 机器也没装 Office
        const OFFICE_TEST: &str = r"HKCU\Software\Microsoft\Office test\Special\Perf";
        reg(&["add", OFFICE_TEST, "/ve", "/t", "REG_SZ", "/d", r"C:\Users\Public\rg-ci-office.dll", "/f"]);
        // 浏览器强制扩展探针（当前用户策略，非商店地址）
        const FORCE: &str = r"HKCU\Software\Policies\Google\Chrome\ExtensionInstallForcelist";
        reg(&["add", FORCE, "/v", "91", "/t", "REG_SZ", "/d", "rgciprobeaaaaaaaaaaaaaaaaaaaaaaa;http://127.0.0.1/rg-ci.xml", "/f"]);
        let p = super::collect_posture();
        reg(&["delete", IFEO, "/f"]);
        reg(&["delete", WORD, "/v", "VBAWarnings", "/f"]);
        reg(&["delete", NETSH, "/v", "rg-ci-probe", "/f"]);
        reg(&["delete", r"HKCU\Software\Microsoft\Office test", "/f"]);
        reg(&["delete", FORCE, "/v", "91", "/f"]);
        let p = p.expect("基线采集应成功");
        assert!(
            p.ifeo_debuggers.iter().any(|e| e.starts_with("rg-ci-probe.exe=>") && e.contains("Public")),
            "未采到镜像劫持: {:?}",
            p.ifeo_debuggers
        );
        assert!(p.office_macros_enabled.contains(&"Word".to_string()), "未采到宏设置: {:?}", p.office_macros_enabled);
        assert!(!p.winlogon_userinit.is_empty(), "Userinit 未采到");
        let extras = &p.autorun_extras;
        assert!(extras.iter().any(|e| e == "lsa_auth=>msv1_0"), "未采到 LSA 认证包: {extras:?}");
        assert!(extras.iter().any(|e| e.starts_with("bootexec=>autocheck")), "未采到 BootExecute: {extras:?}");
        let probe = extras.iter().find(|e| e.starts_with("netsh=>") && e.contains("rg-ci-helper")).expect("未采到 Netsh 探针");
        assert!(crate::engine::detect::autoruns::extra_risk(probe).is_some());
        assert!(extras.iter().any(|e| e.starts_with("officetest=>") && e.contains("rg-ci-office")), "未采到 Office Test 探针: {extras:?}");
        let forced = p.browser_forced_extensions.iter().find(|e| e.contains("rgciprobe")).expect("未采到强制扩展探针");
        assert!(crate::engine::detect::browser_ext::forced_risk(forced).unwrap().0, "{forced}");
        println!("其它驻留点 {extras:?}");
        println!("IFEO {:?} · Shell {} · Userinit {} · 宏 {:?}", p.ifeo_debuggers, p.winlogon_shell, p.winlogon_userinit, p.office_macros_enabled);
    }

    /// 在真实 Windows 上执行采集脚本：凭据加固项都应采到值（Windows CI 执行）
    #[test]
    fn collects_credential_hardening_fields() {
        let p = super::collect_posture().expect("基线采集应成功");
        assert!(p.lsa_protection.is_some(), "LSA 保护未采到: {p:?}");
        assert!(p.wdigest_plaintext.is_some(), "WDigest 未采到: {p:?}");
        assert!(p.ps_scriptblock_logging.is_some(), "脚本日志未采到: {p:?}");
        println!(
            "LSA 保护 {:?} · WDigest 明文 {:?} · 脚本日志 {:?} · NLA {:?} · RDP {:?}",
            p.lsa_protection, p.wdigest_plaintext, p.ps_scriptblock_logging, p.rdp_nla, p.rdp_enabled
        );
    }
}

