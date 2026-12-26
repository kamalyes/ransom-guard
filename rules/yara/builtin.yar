/*
 * Ransom Guard 内置 YARA 规则
 * 编译进程序时经过编码，引擎自身二进制里不出现规则明文
 * meta 约定：family（家族 / 类别）、severity（critical / high / medium）、description（告警说明）
 */

rule Ransom_ESXi_VM_Killer
{
    meta:
        family = "ESXi 勒索软件"
        severity = "critical"
        description = "ELF 程序枚举并强制关闭 ESXi 虚拟机（Babuk / LockBit ESXi 变种加密虚拟磁盘前的典型动作）"
    strings:
        $kill = "esxcli vm process kill" ascii nocase
        $list1 = "vim-cmd vmsvc/getallvms" ascii nocase
        $list2 = "esxcli vm process list" ascii nocase
        $ext1 = ".vmdk" ascii nocase
        $ext2 = ".vmx" ascii nocase
    condition:
        uint32(0) == 0x464c457f and $kill and any of ($list*) and any of ($ext*)
}

rule Ransom_Win_ShadowWipe_Crypto
{
    meta:
        family = "勒索软件"
        severity = "critical"
        description = "PE 程序同时内置删除卷影副本命令、Windows 加密 API 与目录遍历（勒索程序三要素）"
    strings:
        $wipe1 = "delete shadows" ascii wide nocase
        $wipe2 = "shadowcopy delete" ascii wide nocase
        $wipe3 = "resize shadowstorage" ascii wide nocase
        $c1 = "CryptEncrypt" ascii
        $c2 = "BCryptEncrypt" ascii
        $c3 = "CryptGenKey" ascii
        $walk1 = "FindFirstFileW" ascii
        $walk2 = "FindFirstFileExW" ascii
    condition:
        uint16(0) == 0x5a4d and any of ($wipe*) and any of ($c*) and any of ($walk*)
}
