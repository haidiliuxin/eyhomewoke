rule Lab11_02 {
    strings:
        $s0 = "THEBAT.EXE" ascii wide
        $s1 = "OUTLOOK.EXE" ascii wide
        $s2 = "MSIMN.EXE" ascii wide
        $s3 = "AppInit_DLLs" ascii wide
        $s4 = "installer" ascii wide
    condition:
        uint16(0) == 0x5a4d and (all of them)
}
