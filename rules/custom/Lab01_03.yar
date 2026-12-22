rule Lab01_03 {
    strings:
        $s0 = "KERNEL32.dll" ascii wide
        $s1 = { BB D0 01 40 00 BF 00 10 40 00 BE 00 40 40 00 53 }
    condition:
        uint16(0) == 0x5a4d and filesize >= 4500 and filesize <= 5000 and
        (all of them)
}
