rule Lab2_yhzll {
    strings:
        $s0 = "<How to buy girlfriend>" ascii wide
        $s1 = "<Check Payment>" ascii wide
        $s2 = "Girlfriend.txt" ascii wide
    condition:
        uint16(0) == 0x5a4d and filesize >= 2200000 and filesize <= 2900000 and
        ($s0 and ($s1 or $s2))
}
