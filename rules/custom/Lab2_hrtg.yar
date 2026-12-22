rule Lab2_hrtg {
    strings:
        $s0 = "WinIo.dll" wide
        $s1 = "winio32.sys" wide
        $s2 = "winio64.sys" wide
        $s3 = "BeiGuo" ascii wide
    condition:
        uint16(0) == 0x5a4d and filesize >= 40000000 and filesize <= 43000000 and
        ($s0 and $s3 and ($s1 or $s2))
}
