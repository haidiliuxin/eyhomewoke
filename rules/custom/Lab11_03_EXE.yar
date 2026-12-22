rule Lab11_03_EXE {
    strings:
        $s0 = "inet_epar32.dll" ascii wide
        $s1 = "cisvc.exe" ascii wide
        $s2 = "CreateFileMappingA" ascii wide
        $s3 = "MapViewOfFile" ascii wide
    condition:
        uint16(0) == 0x5a4d and (all of them)
}
