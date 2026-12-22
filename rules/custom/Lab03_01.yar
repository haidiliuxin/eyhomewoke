rule Lab03_01 {
    strings:
        $s0 = "WinVMX32" ascii wide
        $s1 = "vmx32to64.exe" ascii wide
        $s2 = "VideoDriver" ascii wide
    condition:
        uint16(0) == 0x5a4d and (all of them)
}
