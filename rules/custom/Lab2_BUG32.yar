rule Lab2_BUG32 {
    strings:
        $s0 = "jsc.exe" ascii wide
        $s1 = "jaq.vbs" ascii wide
        $s2 = "runner.vbs" ascii wide
        $s3 = "wscript.exe" ascii wide
        $s4 = "Winlogon\\Shell" ascii wide
    condition:
        uint16(0) == 0x5a4d and filesize >= 2800000 and filesize <= 3500000 and
        ($s3 and $s4 and 2 of ($s0,$s1,$s2))
}
