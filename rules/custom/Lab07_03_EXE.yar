rule Lab07_03_EXE {
    strings:
        $s0 = "WARNING_THIS_WILL_DESTROY_YOUR_MACHINE" ascii wide
        $s1 = "Lab07-03.dll" ascii wide
        $s2 = "CreateFileMappingA" ascii wide
        $s3 = "MapViewOfFile" ascii wide
    condition:
        uint16(0) == 0x5a4d and (all of them)
}
