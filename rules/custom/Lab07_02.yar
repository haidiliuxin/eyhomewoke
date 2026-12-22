rule Lab07_02 {
    strings:
        $s0 = "www.malwareanalysisbook.com/ad.html" ascii wide
        $s1 = "CoCreateInstance" ascii wide
        $s2 = "SysAllocString" ascii wide
    condition:
        uint16(0) == 0x5a4d and (all of them)
}
