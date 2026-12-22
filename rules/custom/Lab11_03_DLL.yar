rule Lab11_03_DLL {
    strings:
        $s0 = "zzz69806582" ascii wide
        $s1 = "kernel64x.dll" ascii wide
        $s2 = "GetAsyncKeyState" ascii wide
        $s3 = "WriteFile" ascii wide
    condition:
        uint16(0) == 0x5a4d and (all of them)
}
