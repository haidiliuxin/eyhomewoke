rule Lab01_01_DLL {
    strings:
        $s0 = "127.26.152.13" ascii wide
        $s1 = "CreateProcessA" ascii wide
        $s2 = "WS2_32.dll" ascii wide
        $s3 = "hello" ascii wide
    condition:
        uint16(0) == 0x5a4d and filesize >= 155000 and filesize <= 170000 and
        (all of them)
}
