rule Lab2_BossDaMajor {
    strings:
        $s0 = "mrsmajorlauncher.vbs" ascii wide
        $s1 = "mrsmjrgui.exe" ascii wide
        $s2 = "mrsmajoruserinterface.exe" wide
        $s3 = "www.pcfreetime.com" ascii wide
    condition:
        uint16(0) == 0x5a4d and filesize >= 1750000 and filesize <= 2350000 and
        ($s0 and ($s1 or $s2) and $s3)
}
