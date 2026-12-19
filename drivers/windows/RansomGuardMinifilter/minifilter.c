/*
 * RansomGuardMinifilter —— Windows 内核级文件拦截骨架
 *
 * 目标：与 macOS 的 RansomGuardESF 对齐，在 IRP_MJ_CREATE / IRP_MJ_SET_INFORMATION
 * 预处理阶段直接返回 STATUS_ACCESS_DENIED，阻断未授权写入、改名与删除。
 *
 * 策略来源：服务注册表 Parameters（由 scripts/install-minifilter.ps1 从 config.json 写入）
 *   Enabled            DWORD
 *   VaultDirs          REG_MULTI_SZ  （绝对 DOS 路径，如 C:\Kingdee\Data）
 *   AllowedProcesses   REG_MULTI_SZ  （进程名或完整镜像路径）
 *   CanaryPrefixes     REG_MULTI_SZ  （诱饵文件名前缀与隐藏目录名）
 *   RansomExts         REG_MULTI_SZ  （.locked 形式的后缀）
 *
 * 重新加载：用户态通过 FilterConnectCommunicationPort 发送 {Command=1}
 *
 * 说明：这是可编译的骨架，正式分发前必须：
 *   1. 使用 WDK 构建 x64 驱动
 *   2. 用 EV 证书 + Microsoft Partner Center 做驱动签名（WHQL / Attestation）
 *   3. 向 Microsoft 申请 minifilter altitude（本文件暂用 320800 占位）
 */

#include <fltKernel.h>
#include <ntifs.h>
#include <ntstrsafe.h>

#define RG_POOL_TAG 'gRsR'
#define RG_MAX_ENTRIES 64
#define RG_MAX_PATH 520
#define RG_MAX_EXT 32
#define RG_MAX_PREFIX 64

#define RG_MSG_RELOAD 1

#define RG_ACTION_WRITE 1
#define RG_ACTION_CREATE 2
#define RG_ACTION_RENAME 3
#define RG_ACTION_UNLINK 4
#define RG_ACTION_TRUNCATE 5

#define RG_REASON_VAULT 1
#define RG_REASON_CANARY 2
#define RG_REASON_EXT 3

typedef struct _RG_POLICY {
    BOOLEAN Enabled;
    ULONG VaultCount;
    ULONG AllowCount;
    ULONG CanaryCount;
    ULONG ExtCount;
    WCHAR VaultDirs[RG_MAX_ENTRIES][RG_MAX_PATH];
    WCHAR Allowed[RG_MAX_ENTRIES][RG_MAX_PATH];
    WCHAR Canary[RG_MAX_ENTRIES][RG_MAX_PREFIX];
    WCHAR Exts[RG_MAX_ENTRIES][RG_MAX_EXT];
} RG_POLICY;

typedef struct _RG_MESSAGE {
    ULONG Command;
} RG_MESSAGE;

typedef struct _RG_EVENT {
    ULONG Size;
    ULONG Pid;
    ULONG Action;
    ULONG Reason;
    WCHAR Path[RG_MAX_PATH];
} RG_EVENT;

static RG_POLICY gPolicy;
static FAST_MUTEX gPolicyLock;
static PFLT_FILTER gFilter;

static PFLT_PORT gServerPort;
static PFLT_PORT gClientPort;

/* ------------------------------------------------------------------ */
/* 无 CRT 的字符串辅助                                                  */
/* ------------------------------------------------------------------ */

static size_t RgLen(_In_ PCWSTR Text)
{
    size_t n = 0;
    while (Text[n] != L'\0') {
        n++;
    }
    return n;
}

static WCHAR RgUpcase(_In_ WCHAR Ch)
{
    if (Ch >= L'a' && Ch <= L'z') {
        return (WCHAR)(Ch - L'a' + L'A');
    }
    return Ch;
}

static BOOLEAN RgEqualNoCase(_In_ PCWSTR A, _In_ PCWSTR B)
{
    size_t i = 0;
    for (;;) {
        WCHAR a = RgUpcase(A[i]);
        WCHAR b = RgUpcase(B[i]);
        if (a != b) {
            return FALSE;
        }
        if (a == L'\0') {
            return TRUE;
        }
        i++;
    }
}

static BOOLEAN RgPrefixNoCaseN(_In_ PCWSTR Text, _In_ PCWSTR Prefix, _In_ size_t Count)
{
    size_t i;
    for (i = 0; i < Count; i++) {
        if (RgUpcase(Text[i]) != RgUpcase(Prefix[i])) {
            return FALSE;
        }
    }
    return TRUE;
}

static PCWSTR RgLastSlash(_In_ PCWSTR Path)
{
    PCWSTR last = NULL;
    PCWSTR p = Path;
    while (*p != L'\0') {
        if (*p == L'\\' || *p == L'/') {
            last = p;
        }
        p++;
    }
    return last;
}

static PCWSTR RgBaseName(_In_ PCWSTR Path)
{
    PCWSTR slash = RgLastSlash(Path);
    return (slash == NULL) ? Path : slash + 1;
}

/* ------------------------------------------------------------------ */
/* 策略读取                                                            */
/* ------------------------------------------------------------------ */

static NTSTATUS RgOpenParameters(_Out_ PHANDLE Key)
{
    UNICODE_STRING path;
    OBJECT_ATTRIBUTES attrs;

    RtlInitUnicodeString(&path,
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\RansomGuardMinifilter\\Parameters");
    InitializeObjectAttributes(&attrs, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    return ZwOpenKey(Key, KEY_READ, &attrs);
}

/*
 * 读取 REG_MULTI_SZ 到固定步长二维数组
 * Dest 为首元素地址，EntryStride 为单个条目容量（WCHAR）
 */
static NTSTATUS RgReadMultiSz(
    _In_ HANDLE Key,
    _In_ PCWSTR ValueName,
    _Out_writes_(MaxCount * EntryStride) PWCHAR Dest,
    _In_ ULONG EntryStride,
    _In_ ULONG MaxCount,
    _Out_ PULONG Count)
{
    UNICODE_STRING name;
    UCHAR stack[512];
    PKEY_VALUE_PARTIAL_INFORMATION info = (PKEY_VALUE_PARTIAL_INFORMATION)stack;
    BOOLEAN heap = FALSE;
    ULONG length = 0;
    NTSTATUS status;

    *Count = 0;
    RtlInitUnicodeString(&name, ValueName);
    status = ZwQueryValueKey(Key, &name, KeyValuePartialInformation, info, sizeof(stack), &length);
    if (status == STATUS_BUFFER_OVERFLOW || status == STATUS_BUFFER_TOO_SMALL) {
        ULONG need = length + sizeof(WCHAR);
        info = (PKEY_VALUE_PARTIAL_INFORMATION)ExAllocatePool2(POOL_FLAG_PAGED, need, RG_POOL_TAG);
        if (info == NULL) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        heap = TRUE;
        status = ZwQueryValueKey(Key, &name, KeyValuePartialInformation, info, need, &length);
    }
    if (!NT_SUCCESS(status)) {
        if (heap) {
            ExFreePoolWithTag(info, RG_POOL_TAG);
        }
        return status;
    }
    if (info->Type != REG_MULTI_SZ || info->DataLength < sizeof(WCHAR)) {
        if (heap) {
            ExFreePoolWithTag(info, RG_POOL_TAG);
        }
        return STATUS_OBJECT_TYPE_MISMATCH;
    }

    {
        PWCHAR cursor = (PWCHAR)info->Data;
        PWCHAR end = (PWCHAR)(info->Data + info->DataLength);
        while (cursor < end && *cursor != L'\0' && *Count < MaxCount) {
            size_t len = RgLen(cursor);
            if (len > 0 && len < EntryStride) {
                PWCHAR slot = Dest + (*Count) * EntryStride;
                RtlStringCchCopyNW(slot, EntryStride, cursor, EntryStride - 1);
                (*Count)++;
            }
            cursor += len + 1;
        }
    }
    if (heap) {
        ExFreePoolWithTag(info, RG_POOL_TAG);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS RgReadDword(_In_ HANDLE Key, _In_ PCWSTR ValueName, _Out_ PULONG Value)
{
    UNICODE_STRING name;
    UCHAR buffer[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)];
    PKEY_VALUE_PARTIAL_INFORMATION info = (PKEY_VALUE_PARTIAL_INFORMATION)buffer;
    ULONG length = 0;
    NTSTATUS status;

    RtlInitUnicodeString(&name, ValueName);
    status = ZwQueryValueKey(Key, &name, KeyValuePartialInformation, info, sizeof(buffer), &length);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    if (info->Type != REG_DWORD || info->DataLength < sizeof(ULONG)) {
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    *Value = *(PULONG)info->Data;
    return STATUS_SUCCESS;
}

static VOID RgLoadPolicy(VOID)
{
    HANDLE key = NULL;
    RG_POLICY loaded;
    ULONG enabled = 0;

    RtlZeroMemory(&loaded, sizeof(loaded));
    if (!NT_SUCCESS(RgOpenParameters(&key))) {
        DbgPrint("[RansomGuard] 未找到策略注册表，默认关闭拦截\n");
        ExAcquireFastMutex(&gPolicyLock);
        RtlZeroMemory(&gPolicy, sizeof(gPolicy));
        ExReleaseFastMutex(&gPolicyLock);
        return;
    }

    if (NT_SUCCESS(RgReadDword(key, L"Enabled", &enabled))) {
        loaded.Enabled = (enabled != 0);
    }
    RgReadMultiSz(key, L"VaultDirs", &loaded.VaultDirs[0][0], RG_MAX_PATH, RG_MAX_ENTRIES,
                  &loaded.VaultCount);
    RgReadMultiSz(key, L"AllowedProcesses", &loaded.Allowed[0][0], RG_MAX_PATH, RG_MAX_ENTRIES,
                  &loaded.AllowCount);
    RgReadMultiSz(key, L"CanaryPrefixes", &loaded.Canary[0][0], RG_MAX_PREFIX, RG_MAX_ENTRIES,
                  &loaded.CanaryCount);
    RgReadMultiSz(key, L"RansomExts", &loaded.Exts[0][0], RG_MAX_EXT, RG_MAX_ENTRIES,
                  &loaded.ExtCount);
    ZwClose(key);

    ExAcquireFastMutex(&gPolicyLock);
    RtlCopyMemory(&gPolicy, &loaded, sizeof(gPolicy));
    ExReleaseFastMutex(&gPolicyLock);

    DbgPrint("[RansomGuard] 策略已加载 Enabled=%lu vault=%lu allow=%lu canary=%lu ext=%lu\n",
             (ULONG)loaded.Enabled, loaded.VaultCount, loaded.AllowCount, loaded.CanaryCount,
             loaded.ExtCount);
}

/* ------------------------------------------------------------------ */
/* 路径与匹配                                                          */
/* ------------------------------------------------------------------ */

static BOOLEAN RgPathUnder(_In_ PCWSTR Text, _In_ PCWSTR Dir)
{
    size_t n = RgLen(Dir);
    if (n == 0 || !RgPrefixNoCaseN(Text, Dir, n)) {
        return FALSE;
    }
    return Text[n] == L'\0' || Text[n] == L'\\' || Text[n] == L'/';
}

static BOOLEAN RgPathHasComponent(_In_ PCWSTR Path, _In_ PCWSTR Component)
{
    WCHAR needle[RG_MAX_PREFIX + 4];
    size_t i;
    size_t len = RgLen(Component);

    if (len + 4 > RTL_NUMBER_OF(needle)) {
        return FALSE;
    }
    needle[0] = L'\\';
    for (i = 0; i < len; i++) {
        needle[i + 1] = Component[i];
    }
    needle[len + 1] = L'\\';
    needle[len + 2] = L'\0';

    for (i = 0; Path[i] != L'\0'; i++) {
        if (RgPrefixNoCaseN(Path + i, needle, len + 2)) {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN RgExtMatches(_In_ PCWSTR Path, _In_ PCWSTR Ext)
{
    size_t n = RgLen(Path);
    size_t m = RgLen(Ext);
    if (m == 0 || m > n) {
        return FALSE;
    }
    if (Path[n - m] != L'.') {
        return FALSE;
    }
    return RgEqualNoCase(Path + (n - m), Ext);
}

/* 卷设备名 → DOS 前缀（如 C:），小缓存避免每次打开设备对象 */
typedef struct _RG_VOL_CACHE {
    WCHAR Device[128];
    WCHAR Dos[8];
} RG_VOL_CACHE;

static RG_VOL_CACHE gVolCache[8];
static FAST_MUTEX gVolLock;

static BOOLEAN RgVolumeDosPrefix(_In_ PFLT_VOLUME Volume, _Out_writes_(8) PWCHAR Dos)
{
    UNICODE_STRING volumeName;
    ULONG size = 0;
    NTSTATUS status;
    ULONG i;

    Dos[0] = L'\0';
    RtlZeroMemory(&volumeName, sizeof(volumeName));
    status = FltGetVolumeName(Volume, NULL, &size);
    if (status != STATUS_BUFFER_TOO_SMALL && status != STATUS_INVALID_PARAMETER) {
        return FALSE;
    }
    if (size == 0 || size > 128 * sizeof(WCHAR)) {
        return FALSE;
    }
    volumeName.Buffer = ExAllocatePool2(POOL_FLAG_PAGED, size, RG_POOL_TAG);
    if (volumeName.Buffer == NULL) {
        return FALSE;
    }
    volumeName.MaximumLength = (USHORT)size;
    status = FltGetVolumeName(Volume, &volumeName, &size);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(volumeName.Buffer, RG_POOL_TAG);
        return FALSE;
    }

    ExAcquireFastMutex(&gVolLock);
    for (i = 0; i < RTL_NUMBER_OF(gVolCache); i++) {
        if (gVolCache[i].Device[0] != L'\0' && RgEqualNoCase(gVolCache[i].Device, volumeName.Buffer)) {
            RtlStringCchCopyW(Dos, 8, gVolCache[i].Dos);
            ExReleaseFastMutex(&gVolLock);
            ExFreePoolWithTag(volumeName.Buffer, RG_POOL_TAG);
            return TRUE;
        }
    }
    ExReleaseFastMutex(&gVolLock);

    {
        PFILE_OBJECT fileObject = NULL;
        PDEVICE_OBJECT deviceObject = NULL;
        UNICODE_STRING dosName;

        RtlZeroMemory(&dosName, sizeof(dosName));
        status = IoGetDeviceObjectPointer(&volumeName, FILE_READ_ATTRIBUTES, &fileObject,
                                          &deviceObject);
        if (NT_SUCCESS(status)) {
            status = RtlVolumeDeviceToDosName(deviceObject, &dosName);
        }
        if (NT_SUCCESS(status) && dosName.Length >= 2 * sizeof(WCHAR)) {
            PWCHAR p = dosName.Buffer + (dosName.Length / sizeof(WCHAR)) - 2;
            Dos[0] = p[0];
            Dos[1] = p[1];
            Dos[2] = L'\0';

            ExAcquireFastMutex(&gVolLock);
            for (i = 0; i < RTL_NUMBER_OF(gVolCache); i++) {
                if (gVolCache[i].Device[0] == L'\0') {
                    RtlStringCchCopyW(gVolCache[i].Device, RTL_NUMBER_OF(gVolCache[i].Device),
                                      volumeName.Buffer);
                    RtlStringCchCopyW(gVolCache[i].Dos, RTL_NUMBER_OF(gVolCache[i].Dos), Dos);
                    break;
                }
            }
            ExReleaseFastMutex(&gVolLock);
        }
        if (dosName.Buffer != NULL) {
            ExFreePool(dosName.Buffer);
        }
        if (fileObject != NULL) {
            ObDereferenceObject(fileObject);
        }
    }
    ExFreePoolWithTag(volumeName.Buffer, RG_POOL_TAG);
    return Dos[0] != L'\0';
}

static BOOLEAN RgFormatName(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PFLT_FILE_NAME_INFORMATION Info,
    _Out_writes_(RG_MAX_PATH) PWCHAR Path)
{
    WCHAR dos[8] = {0};
    size_t skip;

    Path[0] = L'\0';
    if (!RgVolumeDosPrefix(FltObjects->Volume, dos)) {
        RtlStringCchCopyNW(Path, RG_MAX_PATH, Info->Name.Buffer,
                           Info->Name.Length / sizeof(WCHAR));
        return Path[0] != L'\0';
    }

    /* Info->Name 形如 \Device\HarddiskVolume3\Users\a.txt，跳过卷设备名前缀 */
    skip = Info->Volume.Length / sizeof(WCHAR);
    if (skip >= Info->Name.Length / sizeof(WCHAR)) {
        RtlStringCchCopyNW(Path, RG_MAX_PATH, Info->Name.Buffer,
                           Info->Name.Length / sizeof(WCHAR));
    } else {
        RtlStringCchPrintfW(Path, RG_MAX_PATH, L"%s%s", dos, Info->Name.Buffer + skip);
    }
    return Path[0] != L'\0';
}

static BOOLEAN RgBuildDosPath(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Out_writes_(RG_MAX_PATH) PWCHAR Path)
{
    PFLT_FILE_NAME_INFORMATION info = NULL;
    NTSTATUS status;
    BOOLEAN ok;

    Path[0] = L'\0';
    status = FltGetFileNameInformation(Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &info);
    if (!NT_SUCCESS(status)) {
        return FALSE;
    }
    FltParseFileNameInformation(info);
    ok = RgFormatName(FltObjects, info, Path);
    FltReleaseFileNameInformation(info);
    return ok;
}

/* ------------------------------------------------------------------ */
/* 进程与决策                                                          */
/* ------------------------------------------------------------------ */

static BOOLEAN RgProcessAllowed(_In_ const RG_POLICY *Policy, _In_ PEPROCESS Process)
{
    UNICODE_STRING *imageName = NULL;
    PCWSTR base;
    ULONG i;
    BOOLEAN allowed = FALSE;

    if (Policy->AllowCount == 0) {
        return FALSE;
    }
    if (!NT_SUCCESS(SeLocateProcessImageName(Process, &imageName)) || imageName == NULL) {
        return FALSE;
    }
    base = RgBaseName(imageName->Buffer);

    for (i = 0; i < Policy->AllowCount; i++) {
        if (RgEqualNoCase(Policy->Allowed[i], base) ||
            RgEqualNoCase(Policy->Allowed[i], imageName->Buffer)) {
            allowed = TRUE;
            break;
        }
    }
    ExFreePool(imageName);
    return allowed;
}

typedef struct _RG_DECISION {
    BOOLEAN Deny;
    ULONG Reason;
} RG_DECISION;

static RG_DECISION RgDecide(
    _In_ const RG_POLICY *Policy,
    _In_ ULONG Action,
    _In_ PCWSTR Path,
    _In_opt_ PCWSTR Target,
    _In_ PEPROCESS Process)
{
    RG_DECISION d = {FALSE, 0};
    ULONG i;

    if (!Policy->Enabled) {
        return d;
    }

    /* 保险箱：目录内只允许白名单进程写入 */
    if (Policy->VaultCount > 0 && !RgProcessAllowed(Policy, Process)) {
        for (i = 0; i < Policy->VaultCount; i++) {
            if (RgPathUnder(Path, Policy->VaultDirs[i]) ||
                (Target != NULL && RgPathUnder(Target, Policy->VaultDirs[i]))) {
                d.Deny = TRUE;
                d.Reason = RG_REASON_VAULT;
                return d;
            }
        }
    }

    /* 诱饵：文件名前缀或隐藏诱饵目录 */
    for (i = 0; i < Policy->CanaryCount; i++) {
        PCWSTR base = RgBaseName(Path);
        PCWSTR targetBase = (Target != NULL) ? RgBaseName(Target) : NULL;
        size_t prefixLen = RgLen(Policy->Canary[i]);
        size_t baseLen = RgLen(base);
        size_t targetLen = (targetBase != NULL) ? RgLen(targetBase) : 0;
        if (prefixLen == 0) {
            continue;
        }
        if ((baseLen >= prefixLen && RgPrefixNoCaseN(base, Policy->Canary[i], prefixLen)) ||
            RgPathHasComponent(Path, Policy->Canary[i]) ||
            (targetBase != NULL &&
             ((targetLen >= prefixLen &&
               RgPrefixNoCaseN(targetBase, Policy->Canary[i], prefixLen)) ||
              RgPathHasComponent(Target, Policy->Canary[i])))) {
            d.Deny = TRUE;
            d.Reason = RG_REASON_CANARY;
            return d;
        }
    }

    /* 勒索后缀：删除放行，写入 / 创建 / 改名拦截 */
    if (Action != RG_ACTION_UNLINK) {
        PCWSTR check = (Action == RG_ACTION_RENAME && Target != NULL) ? Target : Path;
        for (i = 0; i < Policy->ExtCount; i++) {
            if (RgExtMatches(check, Policy->Exts[i])) {
                d.Deny = TRUE;
                d.Reason = RG_REASON_EXT;
                return d;
            }
        }
    }
    return d;
}

static VOID RgReportBlock(_In_ ULONG Action, _In_ ULONG Reason, _In_ PCWSTR Path)
{
    RG_EVENT event;

    if (gClientPort == NULL) {
        return;
    }
    RtlZeroMemory(&event, sizeof(event));
    event.Size = sizeof(event);
    event.Pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    event.Action = Action;
    event.Reason = Reason;
    RtlStringCchCopyNW(event.Path, RG_MAX_PATH, Path, RG_MAX_PATH - 1);
    FltSendMessage(gFilter, &gClientPort, &event, sizeof(event), NULL, NULL);
}

static VOID RgDeny(_In_ PFLT_CALLBACK_DATA Data)
{
    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
}

/* ------------------------------------------------------------------ */
/* 回调                                                                */
/* ------------------------------------------------------------------ */

static FLT_PREOP_CALLBACK_STATUS RgPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    ACCESS_MASK access;
    ULONG disposition;
    ULONG action;
    WCHAR path[RG_MAX_PATH] = {0};
    RG_POLICY snapshot;
    RG_DECISION decision;

    UNREFERENCED_PARAMETER(CompletionContext);

    if (Data->Iopb->MajorFunction != IRP_MJ_CREATE) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    access = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    if ((access & (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES |
                   DELETE | WRITE_DAC | WRITE_OWNER)) == 0 &&
        (Data->Iopb->Parameters.Create.Options & FILE_DELETE_ON_CLOSE) == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    disposition = Data->Iopb->Parameters.Create.Options & 0x00FFFFFF;
    if ((Data->Iopb->Parameters.Create.Options & FILE_DELETE_ON_CLOSE) != 0) {
        action = RG_ACTION_UNLINK;
    } else if (disposition == FILE_CREATE) {
        action = RG_ACTION_CREATE;
    } else {
        action = RG_ACTION_WRITE;
    }

    if (!RgBuildDosPath(Data, FltObjects, path)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    ExAcquireFastMutex(&gPolicyLock);
    RtlCopyMemory(&snapshot, &gPolicy, sizeof(snapshot));
    ExReleaseFastMutex(&gPolicyLock);

    decision = RgDecide(&snapshot, action, path, NULL, PsGetCurrentProcess());
    if (!decision.Deny) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    DbgPrint("[RansomGuard] 拒绝 %lu: %ws (reason=%lu)\n", action, path, decision.Reason);
    RgReportBlock(action, decision.Reason, path);
    RgDeny(Data);
    return FLT_PREOP_COMPLETE;
}

static FLT_PREOP_CALLBACK_STATUS RgPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    FILE_INFORMATION_CLASS cls;
    ULONG action;
    WCHAR path[RG_MAX_PATH] = {0};
    WCHAR target[RG_MAX_PATH] = {0};
    PCWSTR targetPtr = NULL;
    RG_POLICY snapshot;
    RG_DECISION decision;

    UNREFERENCED_PARAMETER(CompletionContext);

    cls = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    if (cls == FileRenameInformation || cls == FileRenameInformationEx) {
        action = RG_ACTION_RENAME;
    } else if (cls == FileDispositionInformation || cls == FileDispositionInformationEx) {
        action = RG_ACTION_UNLINK;
    } else if (cls == FileEndOfFileInformation) {
        action = RG_ACTION_TRUNCATE;
    } else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (!RgBuildDosPath(Data, FltObjects, path)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (action == RG_ACTION_RENAME) {
        PFILE_RENAME_INFORMATION renameInfo =
            (PFILE_RENAME_INFORMATION)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
        if (renameInfo != NULL) {
            PFLT_FILE_NAME_INFORMATION info = NULL;
            NTSTATUS st = FltGetDestinationFileNameInformation(
                Data, FltObjects->FileObject, renameInfo->RootDirectory,
                renameInfo->FileName, renameInfo->FileNameLength,
                FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &info);
            if (NT_SUCCESS(st)) {
                WCHAR destination[RG_MAX_PATH] = {0};
                FltParseFileNameInformation(info);
                if (RgFormatName(FltObjects, info, destination)) {
                    RtlStringCchCopyW(target, RG_MAX_PATH, destination);
                    targetPtr = target;
                }
                FltReleaseFileNameInformation(info);
            }
        }
    }

    ExAcquireFastMutex(&gPolicyLock);
    RtlCopyMemory(&snapshot, &gPolicy, sizeof(snapshot));
    ExReleaseFastMutex(&gPolicyLock);

    decision = RgDecide(&snapshot, action, path, targetPtr, PsGetCurrentProcess());
    if (!decision.Deny) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    DbgPrint("[RansomGuard] 拒绝 %lu: %ws -> %ws (reason=%lu)\n", action, path,
             targetPtr ? targetPtr : L"", decision.Reason);
    RgReportBlock(action, decision.Reason, path);
    RgDeny(Data);
    return FLT_PREOP_COMPLETE;
}

static NTSTATUS RgFilterUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    return STATUS_SUCCESS;
}

static const FLT_OPERATION_REGISTRATION gCallbacks[] = {
    {IRP_MJ_CREATE, 0, RgPreCreate, NULL},
    {IRP_MJ_SET_INFORMATION, 0, RgPreSetInformation, NULL},
    {IRP_MJ_OPERATION_END}
};

static const FLT_REGISTRATION gRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    gCallbacks,
    RgFilterUnload,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

/* ------------------------------------------------------------------ */
/* 通信端口：用户态重载策略                                            */
/* ------------------------------------------------------------------ */

static NTSTATUS RgConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionPortCookie)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    UNREFERENCED_PARAMETER(ConnectionPortCookie);
    gClientPort = ClientPort;
    return STATUS_SUCCESS;
}

static VOID RgDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    if (gClientPort != NULL) {
        FltCloseClientPort(gFilter, &gClientPort);
        gClientPort = NULL;
    }
}

static NTSTATUS RgMessage(
    _In_opt_ PVOID ConnectionCookie,
    _In_reads_bytes_opt_(InputBufferSize) PVOID InputBuffer,
    _In_ ULONG InputBufferSize,
    _Out_writes_bytes_to_opt_(OutputBufferSize, *ReturnOutputBufferSize) PVOID OutputBuffer,
    _In_ ULONG OutputBufferSize,
    _Out_ PULONG ReturnOutputBufferSize)
{
    RG_MESSAGE message;

    UNREFERENCED_PARAMETER(ConnectionCookie);
    UNREFERENCED_PARAMETER(OutputBuffer);
    UNREFERENCED_PARAMETER(OutputBufferSize);

    if (InputBuffer == NULL || InputBufferSize < sizeof(RG_MESSAGE)) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlCopyMemory(&message, InputBuffer, sizeof(message));
    if (message.Command == RG_MSG_RELOAD) {
        RgLoadPolicy();
    }
    *ReturnOutputBufferSize = 0;
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* 入口与卸载                                                          */
/* ------------------------------------------------------------------ */

static VOID RgUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    if (gClientPort != NULL) {
        FltCloseClientPort(gFilter, &gClientPort);
        gClientPort = NULL;
    }
    if (gServerPort != NULL) {
        FltCloseCommunicationPort(gServerPort);
        gServerPort = NULL;
    }
    if (gFilter != NULL) {
        FltUnregisterFilter(gFilter);
        gFilter = NULL;
    }
    DbgPrint("[RansomGuard] minifilter 已卸载\n");
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNICODE_STRING portName;
    OBJECT_ATTRIBUTES attrs;
    PSECURITY_DESCRIPTOR sd = NULL;

    UNREFERENCED_PARAMETER(RegistryPath);
    ExInitializeFastMutex(&gPolicyLock);
    ExInitializeFastMutex(&gVolLock);
    RgLoadPolicy();

    DriverObject->DriverUnload = RgUnload;
    status = FltRegisterFilter(DriverObject, &gRegistration, &gFilter);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[RansomGuard] FltRegisterFilter 失败 0x%08X\n", status);
        return status;
    }

    RtlInitUnicodeString(&portName, L"\\RansomGuardMinifilterPort");
    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (NT_SUCCESS(status)) {
        InitializeObjectAttributes(&attrs, &portName,
                                   OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, sd);
        status = FltCreateCommunicationPort(gFilter, &gServerPort, &attrs, NULL, RgConnect,
                                            RgDisconnect, RgMessage, 1);
        FltFreeSecurityDescriptor(sd);
    }
    if (!NT_SUCCESS(status)) {
        DbgPrint("[RansomGuard] 创建通信端口失败 0x%08X\n", status);
        FltUnregisterFilter(gFilter);
        gFilter = NULL;
        return status;
    }

    status = FltStartFiltering(gFilter);
    if (!NT_SUCCESS(status)) {
        FltCloseCommunicationPort(gServerPort);
        gServerPort = NULL;
        FltUnregisterFilter(gFilter);
        gFilter = NULL;
        return status;
    }
    DbgPrint("[RansomGuard] minifilter 已启动\n");
    return STATUS_SUCCESS;
}
