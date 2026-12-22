rule Lab07_01 {
    strings:
        $s0 = "MalService" ascii wide
        $s1 = "HGL345" ascii wide
        $s2 = "www.malwareanalysisbook.com" ascii wide
        $s3 = "InternetOpenUrlA" ascii wide
    condition:
        uint16(0) == 0x5a4d and (all of them)
}
