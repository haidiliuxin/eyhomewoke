rule Lab01_01_EXE {
    strings:
        $s0 = "kerne132.dll" ascii wide
        $s1 = "Lab01-01.dll" ascii wide
        $s2 = "WARNING_THIS_WILL_DESTROY_YOUR_MACHINE" ascii wide
    condition:
        uint16(0) == 0x5a4d and filesize >= 15000 and filesize <= 18000 and
        (all of them)
}
