// RansomGuardESF —— 内核级拦截 helper
//
// 需要 Apple 特批的 com.apple.developer.endpoint-security.client entitlement，
// 并以 root 运行（LaunchDaemon 或 sudo）。职责：
//   1. 读取 Rust 侧生成的策略 JSON（保险箱目录 / 写入白名单 / 诱饵特征 / 勒索后缀）
//   2. 订阅 AUTH_OPEN（写模式）/ AUTH_CREATE / AUTH_TRUNCATE / AUTH_RENAME / AUTH_UNLINK
//      EndpointSecurity 没有 AUTH_WRITE，写入拦截通过 AUTH_OPEN 的 FWRITE 标志判定
//   3. 命中策略时直接返回 DENY（open 事件用 es_respond_flags_result 归零），由内核阻断文件操作
//   4. 通过 stdout 输出 NDJSON 状态与拦截事件，Rust 侧解析后抬告警
//
// 输出协议（每行一个 JSON）：
//   {"event":"esf_status","state":"connected","message":"..."}
//   {"event":"esf_block","pid":123,"action":"write","path":"...","target":"...","reason":"...","process":"..."}
//   {"event":"esf_stats","processed":10,"denied":2}
//   {"event":"esf_file","pid":123,"action":"write|create|rename|unlink|truncate","path":"...","target":"..."}
//   {"event":"esf_exit","pid":123}
//   {"event":"esf_exec","pid":123,"ppid":1,"path":"...","args":["/bin/sh","-c","..."],"env":["DYLD_INSERT_LIBRARIES=..."]}
//
// esf_file 是已放行的文件写操作（带精确 PID），供 Rust 侧进程级勒索行为评分引擎使用；
// 写入以 NOTIFY_CLOSE(modified) 为准，此时内容已落盘，可做格式与熵探测。
// esf_exec 每个新进程都回传（实时进程规则，短命命令不再错过轮询）；参数最多 64 个、共 8KB，
// 环境变量只带 DYLD_*（动态库注入检测用）。
//   {"event":"esf_error","code":2,"message":"..."}

import Darwin
import EndpointSecurity
import Foundation

// MARK: - 策略

struct Policy {
    var enforce = true
    var fileGuard = true
    var vaultEnabled = true
    var vaultDirs: [String] = []
    var allowedProcesses: [String] = []
    var canaryPrefix = ".ransomguard_canary"
    var canarySubdirs: [String] = []
    var ransomExts: [String] = []

    static func load(path: String) -> Policy? {
        guard let data = FileManager.default.contents(atPath: path) else { return nil }
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        var p = Policy()
        p.enforce = obj["enforce"] as? Bool ?? true
        p.fileGuard = obj["file_guard"] as? Bool ?? true
        p.vaultEnabled = obj["vault_enabled"] as? Bool ?? true
        p.vaultDirs = (obj["vault_dirs"] as? [String] ?? []).filter { $0.hasPrefix("/") }
        p.allowedProcesses = obj["allowed_processes"] as? [String] ?? []
        p.canaryPrefix = obj["canary_prefix"] as? String ?? p.canaryPrefix
        p.canarySubdirs = obj["canary_subdirs"] as? [String] ?? []
        p.ransomExts = (obj["ransom_exts"] as? [String] ?? [])
            .map { $0.lowercased() }
            .filter { $0.hasPrefix(".") && $0.count > 1 }
        return p
    }
}

// MARK: - NDJSON 输出

let outputLock = NSLock()

func emit(_ obj: [String: Any]) {
    guard let data = try? JSONSerialization.data(withJSONObject: obj, options: []) else { return }
    outputLock.lock()
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write(Data([0x0A]))
    outputLock.unlock()
}

func emitError(code: Int32, _ message: String) {
    emit(["event": "esf_error", "code": Int(code), "message": message])
}

func tokenString(_ token: es_string_token_t) -> String {
    guard let data = token.data, token.length > 0 else { return "" }
    return String(decoding: UnsafeRawBufferPointer(start: data, count: token.length), as: UTF8.self)
}

func normalize(_ path: String) -> String {
    var p = path
    while p.count > 1 && p.hasSuffix("/") {
        p.removeLast()
    }
    return p
}

func joinPath(_ dir: String, _ name: String) -> String? {
    if name.isEmpty { return nil }
    return dir.hasSuffix("/") ? dir + name : dir + "/" + name
}

func renameDestination(_ event: es_event_rename_t) -> String? {
    if event.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE {
        let path = tokenString(event.destination.existing_file.pointee.path)
        return path.isEmpty ? nil : path
    }
    let dir = tokenString(event.destination.new_path.dir.pointee.path)
    return joinPath(dir, tokenString(event.destination.new_path.filename))
}

func createDestination(_ event: es_event_create_t) -> String? {
    if event.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE {
        let path = tokenString(event.destination.existing_file.pointee.path)
        return path.isEmpty ? nil : path
    }
    let dir = tokenString(event.destination.new_path.dir.pointee.path)
    return joinPath(dir, tokenString(event.destination.new_path.filename))
}

// MARK: - 决策引擎

/// 不参与行为评分的系统路径前缀（系统卷与系统数据库写入量大且与用户数据无关）
let telemetrySkipPrefixes = [
    "/System/", "/usr/", "/bin/", "/sbin/", "/dev/", "/private/var/db/",
    "/private/var/log/", "/Library/Caches/", "/private/var/folders/",
]

final class Engine {
    let policy: Policy
    /// RansomGuard 主进程 PID：其自身写入不回传
    var ownerPid: Int32 = 0
    private var processed = 0
    private var denied = 0
    private let lock = NSLock()

    init(policy: Policy) {
        self.policy = policy
    }

    func snapshot() -> (Int, Int) {
        lock.lock()
        defer { lock.unlock() }
        return (processed, denied)
    }

    private func isCanary(_ path: String) -> Bool {
        let name = (path as NSString).lastPathComponent.lowercased()
        if name.hasPrefix(policy.canaryPrefix.lowercased()) { return true }
        let subdirs = Set(policy.canarySubdirs.map { $0.lowercased() })
        guard !subdirs.isEmpty else { return false }
        return path.split(separator: "/").contains { subdirs.contains(String($0).lowercased()) }
    }

    private func underVault(_ path: String) -> Bool {
        let p = normalize(path)
        for dir in policy.vaultDirs {
            let d = normalize(dir)
            if p == d || p.hasPrefix(d + "/") { return true }
        }
        return false
    }

    private func writerAllowed(_ processPath: String) -> Bool {
        let lower = processPath.lowercased()
        let base = (lower as NSString).lastPathComponent
        return policy.allowedProcesses.contains { item in
            let x = item.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            return !x.isEmpty && (x == base || x == lower)
        }
    }

    private func hasRansomExt(_ path: String) -> Bool {
        let lower = path.lowercased()
        return policy.ransomExts.contains { lower.hasSuffix($0) }
    }

    private func decide(
        action: String, path: String, target: String?, processPath: String
    ) -> (Bool, String) {
        if !policy.enforce || !policy.fileGuard {
            return (true, "文件驱动拦截未启用")
        }
        if path.isEmpty && (target ?? "").isEmpty {
            return (true, "路径为空")
        }
        if policy.vaultEnabled && !policy.vaultDirs.isEmpty && !writerAllowed(processPath) {
            if !path.isEmpty && underVault(path) {
                return (false, "保险箱目录：进程不在写入白名单")
            }
            if let t = target, !t.isEmpty, underVault(t) {
                return (false, "保险箱目录：拒绝未授权进程写入")
            }
        }
        if !path.isEmpty && isCanary(path) {
            return (false, "拒绝修改/删除诱饵蜜罐文件")
        }
        if let t = target, !t.isEmpty, isCanary(t) {
            return (false, "拒绝覆盖诱饵蜜罐文件")
        }
        if action != "unlink" {
            let check = action == "rename" ? (target ?? path) : path
            if !check.isEmpty && hasRansomExt(check) {
                return (false, "拒绝写入/改名勒索加密后缀")
            }
        }
        return (true, "未命中拦截规则")
    }

    private func emitFile(pid: Int32, action: String, path: String, target: String?) {
        if path.isEmpty || pid == ownerPid || pid == getpid() { return }
        if telemetrySkipPrefixes.contains(where: { path.hasPrefix($0) }) { return }
        emit([
            "event": "esf_file",
            "pid": Int(pid),
            "action": action,
            "path": path,
            "target": target ?? "",
        ])
    }

    /// 进程启动带 DYLD_* 环境变量时回传：内核从 macOS 新版起不再把别的进程的环境变量给普通程序读，只有 ESF 拿得到
    private func emitExec(_ msg: es_message_t, pid: Int32) {
        if pid == ownerPid || pid == getpid() { return }
        var exec = msg.event.exec
        let count = es_exec_env_count(&exec)
        var dyld: [String] = []
        var i: UInt32 = 0
        while i < count {
            let entry = tokenString(es_exec_env(&exec, i))
            if entry.hasPrefix("DYLD_") { dyld.append(entry) }
            i += 1
        }
        var args: [String] = []
        var budget = 8192
        let argc = es_exec_arg_count(&exec)
        var j: UInt32 = 0
        while j < argc && j < 64 && budget > 0 {
            let arg = String(tokenString(es_exec_arg(&exec, j)).prefix(budget))
            budget -= arg.utf8.count
            args.append(arg)
            j += 1
        }
        emit([
            "event": "esf_exec",
            "pid": Int(pid),
            "ppid": Int(exec.target.pointee.ppid),
            "path": tokenString(exec.target.pointee.executable.pointee.path),
            "args": args,
            "env": dyld,
        ])
    }

    func handle(client: OpaquePointer, message: UnsafePointer<es_message_t>) {
        let msg = message.pointee
        let msgPid = Int32(bitPattern: msg.process.pointee.audit_token.val.5)

        // NOTIFY 事件无需回应：只回传遥测
        switch msg.event_type {
        case ES_EVENT_TYPE_NOTIFY_CLOSE:
            if msg.event.close.modified {
                emitFile(
                    pid: msgPid, action: "write",
                    path: tokenString(msg.event.close.target.pointee.path), target: nil)
            }
            return
        case ES_EVENT_TYPE_NOTIFY_EXIT:
            emit(["event": "esf_exit", "pid": Int(msgPid)])
            return
        case ES_EVENT_TYPE_NOTIFY_EXEC:
            emitExec(msg, pid: msgPid)
            return
        default:
            break
        }
        var action = ""
        var path = ""
        var target: String?
        var openFlags: Int32 = 0
        var isOpen = false

        switch msg.event_type {
        case ES_EVENT_TYPE_AUTH_OPEN:
            // 写入拦截核心：只读 open 直接按原 flags 放行，写模式进入策略判定
            let flags = msg.event.open.fflag
            if (flags & FWRITE) == 0 {
                es_respond_flags_result(client, message, UInt32(bitPattern: flags), false)
                lock.lock()
                processed += 1
                lock.unlock()
                return
            }
            action = "write"
            openFlags = flags
            isOpen = true
        case ES_EVENT_TYPE_AUTH_CREATE:
            action = "create"
            path = createDestination(msg.event.create) ?? ""
        case ES_EVENT_TYPE_AUTH_TRUNCATE:
            action = "truncate"
            path = tokenString(msg.event.truncate.target.pointee.path)
        case ES_EVENT_TYPE_AUTH_UNLINK:
            action = "unlink"
            path = tokenString(msg.event.unlink.target.pointee.path)
        case ES_EVENT_TYPE_AUTH_RENAME:
            action = "rename"
            path = tokenString(msg.event.rename.source.pointee.path)
            target = renameDestination(msg.event.rename)
        default:
            return
        }

        if isOpen {
            path = tokenString(msg.event.open.file.pointee.path)
        }

        let processPath = tokenString(msg.process.pointee.executable.pointee.path)
        let pid = msgPid
        let (allow, reason) = decide(
            action: action, path: path, target: target, processPath: processPath)

        lock.lock()
        processed += 1
        if !allow { denied += 1 }
        lock.unlock()

        if isOpen {
            let flags = allow ? UInt32(bitPattern: openFlags) : 0
            es_respond_flags_result(client, message, flags, false)
        } else {
            let result: es_auth_result_t = allow ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY
            es_respond_auth_result(client, message, result, false)
        }

        if allow && !isOpen {
            emitFile(pid: pid, action: action, path: path, target: target)
        }

        if !allow {
            emit([
                "event": "esf_block",
                "pid": Int(pid),
                "action": action,
                "path": path,
                "target": target ?? "",
                "reason": reason,
                "process": processPath,
            ])
        }
    }
}

// MARK: - 生命周期

func argValue(_ name: String) -> String? {
    let args = CommandLine.arguments
    guard let idx = args.firstIndex(of: name), idx + 1 < args.count else { return nil }
    let value = args[idx + 1]
    return value.hasPrefix("--") ? nil : value
}

func describe(_ result: es_new_client_result_t) -> String {
    switch result {
    case ES_NEW_CLIENT_RESULT_SUCCESS:
        return "成功"
    case ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED:
        return "缺少 EndpointSecurity entitlement（需 Apple 特批签名）"
    case ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED:
        return "权限不足：ESF 客户端需以 root 运行"
    case ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED:
        return "系统未允许：请在「系统设置 → 隐私与安全性 → 完全磁盘访问」授权"
    case ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS:
        return "ESF 客户端数量超限，请先退出其它安全软件"
    default:
        return "创建 ESF 客户端失败（错误码 \(result.rawValue)）"
    }
}

var activeClient: OpaquePointer?
var engineRef: Engine?

func shutdown(_ code: Int32) -> Never {
    if let client = activeClient {
        es_unsubscribe_all(client)
        es_delete_client(client)
        activeClient = nil
    }
    exit(code)
}

let policyPath = argValue("--policy")
guard let policyPath else {
    emitError(code: 2, "用法: RansomGuardESF --policy <策略 JSON> [--probe] [--parent-pid N]")
    exit(2)
}
guard let policy = Policy.load(path: policyPath) else {
    emitError(code: 2, "策略文件不存在或格式非法: \(policyPath)")
    exit(2)
}

let engine = Engine(policy: policy)
engineRef = engine

var client: OpaquePointer?
let createResult = es_new_client(&client) { client, message in
    engine.handle(client: client, message: message)
}

guard createResult == ES_NEW_CLIENT_RESULT_SUCCESS, let esClient = client else {
    emitError(code: Int32(createResult.rawValue), describe(createResult))
    exit(2)
}
activeClient = esClient

if CommandLine.arguments.contains("--probe") {
    emit([
        "event": "esf_status",
        "state": "entitled",
        "message": "EndpointSecurity 客户端可用",
    ])
    shutdown(0)
}

let events: [es_event_type_t] = [
    ES_EVENT_TYPE_AUTH_OPEN,
    ES_EVENT_TYPE_AUTH_CREATE,
    ES_EVENT_TYPE_AUTH_TRUNCATE,
    ES_EVENT_TYPE_AUTH_RENAME,
    ES_EVENT_TYPE_AUTH_UNLINK,
    ES_EVENT_TYPE_NOTIFY_CLOSE,
    ES_EVENT_TYPE_NOTIFY_EXIT,
    ES_EVENT_TYPE_NOTIFY_EXEC,
]
let subscribeResult = events.withUnsafeBufferPointer { buffer in
    es_subscribe(esClient, buffer.baseAddress!, UInt32(buffer.count))
}
guard subscribeResult == ES_RETURN_SUCCESS else {
    emitError(code: Int32(subscribeResult.rawValue), "订阅 AUTH 文件事件失败")
    shutdown(2)
}

emit([
    "event": "esf_status",
    "state": "connected",
    "message":
        "内核拦截已就绪 · 保险箱 \(policy.vaultDirs.count) 个目录 · 白名单 \(policy.allowedProcesses.count) 项 · 勒索后缀 \(policy.ransomExts.count) 条",
])

let queue = DispatchQueue(label: "com.kamalyes.ransomguard.esf")
let statsTimer = DispatchSource.makeTimerSource(queue: queue)
statsTimer.schedule(deadline: .now() + 60, repeating: 60)
statsTimer.setEventHandler {
    let (processed, denied) = engine.snapshot()
    emit(["event": "esf_stats", "processed": processed, "denied": denied])
}
statsTimer.resume()

for sig in [SIGTERM, SIGINT] {
    signal(sig, SIG_IGN)
    let source = DispatchSource.makeSignalSource(signal: sig, queue: queue)
    source.setEventHandler { shutdown(0) }
    source.resume()
}

// 父进程退出后自动结束，避免残留 root ESF 客户端
if let parent = argValue("--parent-pid").flatMap({ Int32($0) }), parent > 0 {
    engine.ownerPid = parent
    let timer = DispatchSource.makeTimerSource(queue: queue)
    timer.schedule(deadline: .now() + 5, repeating: 5)
    timer.setEventHandler {
        if kill(parent, 0) != 0 { shutdown(0) }
    }
    timer.resume()
}

dispatchMain()
