rule Lab11_01 {
    strings:
        $s0 = "TGAD" ascii wide
        $s1 = "msgina32.dll" ascii wide
        $s2 = "msutil32.sys" ascii wide
        $s3 = "Wlx" ascii wide
    condition:
        uint16(0) == 0x5a4d and (all of them)
}
