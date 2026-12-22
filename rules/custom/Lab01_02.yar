rule Lab01_02 {
    strings:
        $s0 = "UPX0" ascii wide
        $s1 = "UPX1" ascii wide
        $s2 = "WININET.dll" ascii wide
        $s3 = "http://w" ascii wide
    condition:
        uint16(0) == 0x5a4d and filesize >= 2500 and filesize <= 4000 and
        (all of them)
}
