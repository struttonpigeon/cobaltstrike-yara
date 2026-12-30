/*
    Cobalt Strike Artifact Kit output (EXE / DLL carrying a stageless payload)

    Built from three real files: the default CS 4.11 Artifact Kit x64 EXE,
    x64 DLL and x86 EXE (see samples/known_hashes.txt). In all three, a
    section starts with a small structure followed by the payload XORed
    with a random 8-byte key:

        +0x00  uint32  file offset of the payload (= this field's offset + 0x18)
        +0x04  uint32  payload length
        +0x08  8 bytes XOR key (random per file)
        +0x10  8 bytes zero
        +0x18  payload, XORed with the key; plaintext starts with the
               prepended loader (see cs_prepend_loader.yar)

    The structure sat at section offset 0x20 in all three samples. The rule
    scans the first 128 bytes of each section so a small shift still matches.
    A rebuilt or customised Artifact Kit can change all of this.
*/

import "pe"

rule CobaltStrike_ArtifactKit_Xor8_Payload : core
{
    meta:
        description = "PE with a Cobalt Strike prepended loader stored under an 8-byte XOR key (default 4.11 Artifact Kit layout)"
        author      = "struttonpigeon"
        date        = "2026-12-20"
        modified    = "2026-12-20"
        version     = "1"
        reference   = "https://www.cobaltstrike.com/product/features/artifact-kit"
        validation  = "3 real samples (default CS 4.11 Artifact Kit x64 EXE, x64 DLL, x86 EXE, lab); 0 hits on 22,027 benign PE files."
        mitre_attack = "S0154, T1027.009, T1620"
        severity    = "high"
        tlp         = "clear"

    condition:
        uint16(0) == 0x5A4D and
        for any s in pe.sections : (
            s.raw_data_size > 0x1000 and
            for any i in (0..15) : (
                uint32(s.raw_data_offset + i * 8) == s.raw_data_offset + i * 8 + 0x18 and
                uint32(s.raw_data_offset + i * 8 + 4) < s.raw_data_size and
                (
                    /* key XOR payload == x64 loader entry 48 89 5C 24 18 55 56 57 */
                    (
                        (uint32(s.raw_data_offset + i * 8 + 0x18) ^ uint32(s.raw_data_offset + i * 8 + 8)) == 0x245C8948 and
                        (uint32(s.raw_data_offset + i * 8 + 0x1C) ^ uint32(s.raw_data_offset + i * 8 + 12)) == 0x57565518
                    ) or
                    /* key XOR payload == x86 loader entry 55 8B EC 83 E4 F8 81 EC */
                    (
                        (uint32(s.raw_data_offset + i * 8 + 0x18) ^ uint32(s.raw_data_offset + i * 8 + 8)) == 0x83EC8B55 and
                        (uint32(s.raw_data_offset + i * 8 + 0x1C) ^ uint32(s.raw_data_offset + i * 8 + 12)) == 0xEC81F8E4
                    )
                )
            )
        )
}


rule CobaltStrike_ArtifactKit_Slot_Format : core
{
    meta:
        description = "Default CS 4.11 Artifact Kit name format string (13 x %c then slot-%d) in a PE file"
        author      = "struttonpigeon"
        date        = "2026-12-20"
        modified    = "2026-12-20"
        version     = "1"
        reference   = "https://www.cobaltstrike.com/product/features/artifact-kit"
        validation  = "3 real samples (default CS 4.11 Artifact Kit x64 EXE, x64 DLL, x86 EXE, lab); 0 hits on 22,027 benign PE files. Replaces the older MSSE-%d-server format in this kit."
        mitre_attack = "S0154, T1559"
        severity    = "high"
        tlp         = "clear"

    strings:
        $fmt = "%c%c%c%c%c%c%c%c%c%c%c%c%cslot-%d" ascii wide

    condition:
        uint16(0) == 0x5A4D and $fmt
}
