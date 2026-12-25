// Independent experimental heuristic; not a family attribution.
rule Experimental_PE_Ransom_Context {
    strings:
        $note1 = "your files have been encrypted" wide ascii nocase
        $note2 = "your files are encrypted" wide ascii nocase
        $note3 = "decrypt your files" wide ascii nocase
        $pay1 = "bitcoin" wide ascii nocase
        $pay2 = "monero" wide ascii nocase
        $pay3 = ".onion" wide ascii nocase
        $crypto1 = "CryptEncrypt" ascii fullword
        $crypto2 = "BCryptEncrypt" ascii fullword
    condition:
        filesize >= 256 and uint16(0) == 0x5a4d and
        uint32(uint32(0x3c)) == 0x00004550 and
        any of ($note*) and any of ($pay*) and any of ($crypto*)
}
