rule Lab07_03_DLL {
    strings:
        $s0 = "SADFHUHF" ascii wide
        $s1 = "127.26.152.13" ascii wide
        $s2 = "CreateProcessA" ascii wide
        $s3 = "hello" ascii wide
    condition:
        uint16(0) == 0x5a4d and (all of them)
}
