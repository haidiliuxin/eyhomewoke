rule Lab01_04 {
    strings:
        $s0 = "sfc_os.dll" ascii wide
        $s1 = "http://www.practicalmalwareanalysis.com/updater.exe" ascii wide
    condition:
        uint16(0) == 0x5a4d and filesize >= 35000 and filesize <= 39000 and
        (all of them)
}
