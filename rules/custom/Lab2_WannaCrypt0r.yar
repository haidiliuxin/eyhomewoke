rule Lab2_WannaCrypt0r {
    strings:
        $s0 = "WanaCrypt0r" wide
        $s1 = ".backup" wide
        $s2 = ".sqlite3" wide
        $s3 = ".onetoc2" wide
    condition:
        uint16(0) == 0x5a4d and filesize >= 3000000 and filesize <= 4000000 and
        ($s0 and 2 of them)
}
