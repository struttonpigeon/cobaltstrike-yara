/*
    Cobalt Strike 4.11+ — prepended loader, masked payload and Beacon image
    Author:      struttonpigeon
    Date:        2026-12-19

    Since Cobalt Strike 4.11 the default stageless payload is no longer
    a Beacon DLL with a ReflectiveLoader export. It is:

        [ loader code, ~8 KB (x86) or ~10 KB (x64), plaintext ]
        [ payload header, 0x44 bytes, holds a 32-byte XOR key ]
        [ Beacon PE, XOR-masked with that key ]

    The Beacon and its config are therefore invisible to static rules
    until unmasked, but the loader in front of them is plain code and the
    header has a checkable shape. These rules target those two parts, plus
    the Beacon image once it is unmasked in memory.

    PROVENANCE. Every pattern marked [sample] was taken from real CS 4.11
    stageless HTTP Beacons generated in a licensed training lab (SHA-256
    hashes and details in samples/known_hashes.txt). Six were checked:
        x64  four builds, loaders byte-identical (0x2775 bytes),
             including System Call = None, Direct and Indirect
        x86  two builds, loaders byte-identical (0x20DE bytes)
    Only the XOR key and the Beacon behind the loader change between
    builds of one architecture. Other Cobalt Strike versions and custom
    loaders are unverified, so treat a miss as "not this loader", never
    as "clean". Patterns marked [public] come from published descriptions
    and were not confirmed on a sample.

    Layout of the payload header in all six samples, relative to its start:
        +0x00  00 00 00 00
        +0x04  01 00 00 00
        +0x08  64 00 00 00
        +0x0C  payload length L
        +0x10  L + 0x30
        +0x14  01 00 00 00
        +0x18  20 00 00 00      key length (32)
        +0x1C  L
        +0x20  L
        +0x24  32-byte XOR key
        +0x44  masked payload; its first 8 plaintext bytes are zero, so
               the first 8 masked bytes equal the first 8 key bytes
*/

rule CobaltStrike_PrependLoader_x64 : core
{
    meta:
        description = "Cobalt Strike 4.11+ prepended (sRDI-style) x64 loader code in front of a masked Beacon"
        author      = "struttonpigeon"
        date        = "2026-12-19"
        modified    = "2026-12-19"
        version     = "1"
        reference   = "https://www.cobaltstrike.com/blog/cobalt-strike-411-shh-beacon-is-sleeping"
        validation  = "4 real samples (CS 4.11 x64 stageless, lab) with byte-identical loaders; see samples/known_hashes.txt"
        mitre_attack = "S0154, T1620"
        severity    = "high"
        tlp         = "clear"

    strings:
        /* [sample] Entry: save non-volatiles, large frame, call the
           get-data-pointer helper, zero five registers, memset(.., 0, 16). */
        $entry = {
            48 89 5C 24 18 55 56 57 41 54 41 55 41 56 41 57
            48 8D AC 24 ?? ?? FF FF
            48 81 EC ?? ?? 00 00
            E8 ?? ?? 00 00
            48 8B D8 48 8D 4C 24 60 33 C0 33 D2
            44 8B F8 44 8B F0 8B F8 44 8B E0
            44 8D 40 10 E8
        }

        /* [sample] lea rax,[rip+x]; inc rax; ret; int3 — returns the
           address of the payload header that follows the code. */
        $get_data = { 48 8D 05 ?? ?? 00 00 48 FF C0 C3 CC }

        /* [sample] Header check: cmp word [r13+2], (r12d+1) */
        $hdr_check = { 41 8D 44 24 01 66 41 39 45 02 75 }

        /* [sample] API-name hash: ror ebx,13; movsx ecx,al; cmp al,'a';
           jl +3; add ebx,-0x20 (upper-cases before adding). */
        $hash_loop = { C1 CB 0D 0F BE C8 3C 61 7C 03 83 C3 E0 }

        /* [sample] Hash seed loaded before the loop: mov ebx, 0x17751011 */
        $hash_seed = { BB 11 10 75 17 }

        /* [sample] Builds a syscall stub on the stack:
           "4C 8B D1 B8" = mov r10,rcx; mov eax,imm32 */
        $sys_stub = { C7 44 24 ?? 4C 8B D1 B8 }

        /* [sample] mov r9d/r8d, <API hash> — nine of the ~60 hashes the
           loader resolves. They depend on the seed above. */
        $api_1 = { 41 B9 63 6C 6C 5B }
        $api_2 = { 41 B9 9F 00 30 A0 }
        $api_3 = { 41 B9 C6 4A C0 56 }
        $api_4 = { 41 B9 0F 35 9B 7B }
        $api_5 = { 41 B9 10 35 9B FB }
        $api_6 = { 41 B9 2E 7D 07 3E }
        $api_7 = { 41 B8 88 47 DC 01 }
        $api_8 = { 41 B8 41 E3 D1 79 }
        $api_9 = { 41 B8 D7 32 0B EF }

    condition:
        ($entry and 2 of ($get_data, $hdr_check, $hash_loop, $sys_stub)) or
        ($hash_loop and $hash_seed and 4 of ($api_*))
}


rule CobaltStrike_PrependLoader_MaskedPayload : core
{
    meta:
        description = "Cobalt Strike 4.11+ payload header: length fields, 32-byte XOR key, and masked data that begins with the key itself"
        author      = "struttonpigeon"
        date        = "2026-12-19"
        modified    = "2026-12-19"
        version     = "1"
        reference   = "https://www.cobaltstrike.com/blog/cobalt-strike-411-shh-beacon-is-sleeping"
        validation  = "6 real samples (CS 4.11 stageless, 4 x64 and 2 x86, lab); see samples/known_hashes.txt"
        mitre_attack = "S0154, T1027"
        severity    = "high"
        tlp         = "clear"

    strings:
        /* [sample] Header from +0x04 to +0x23 (see file comment). */
        $hdr = {
            01 00 00 00 64 00 00 00
            ?? ?? ?? 00 ?? ?? ?? 00
            01 00 00 00 20 00 00 00
            ?? ?? ?? 00 ?? ?? ?? 00
        }

    condition:
        #hdr < 1024 and
        for any i in (1..#hdr) : (
            /* the three copies of the payload length agree */
            uint32(@hdr[i] + 8) > 0x8000 and
            uint32(@hdr[i] + 8) == uint32(@hdr[i] + 24) and
            uint32(@hdr[i] + 8) == uint32(@hdr[i] + 28) and
            uint32(@hdr[i] + 12) == uint32(@hdr[i] + 8) + 0x30 and
            /* key at +0x20, masked payload at +0x40 (relative to $hdr):
               eight zero plaintext bytes XOR key == key */
            uint32(@hdr[i] + 0x20) == uint32(@hdr[i] + 0x40) and
            uint32(@hdr[i] + 0x24) == uint32(@hdr[i] + 0x44) and
            uint32(@hdr[i] + 0x20) != 0
        )
}


rule CobaltStrike_PrependLoader_x64_Xor35 : core
{
    meta:
        description = "Cobalt Strike 4.11+ prepended loader entry XORed with 0x23 (payload.ps1 '-bxor 35' form), raw or Base64"
        author      = "struttonpigeon"
        date        = "2026-12-19"
        modified    = "2026-12-19"
        version     = "1"
        reference   = "https://www.cobaltstrike.com/blog/cobalt-strike-411-shh-beacon-is-sleeping"
        validation  = "2 real samples: Base64 strings inside PowerShell payload templates (CS 4.11 x64, lab)"
        mitre_attack = "S0154, T1059.001, T1027"
        severity    = "high"
        tlp         = "clear"

    strings:
        /* [sample] First 20 bytes of $entry above, each XORed with 0x23.
           The plain bytes are an ordinary MSVC prologue and would match
           benign code; XORed with 0x23 they are not. */
        $x35_raw = { 6B AA 7F 07 3B 76 75 74 62 77 62 76 62 75 62 74 6B AE 8F 07 }
        $x35_b64 = "\x6b\xaa\x7f\x07\x3b\x76\x75\x74\x62\x77\x62\x76\x62\x75\x62\x74\x6b\xae\x8f\x07" base64 base64wide

    condition:
        any of them
}


rule CobaltStrike_PrependLoader_x64_Base64 : core
{
    meta:
        description = "Cobalt Strike 4.11+ prepended loader as plain Base64 text (payload pasted, embedded in a script, or carried in a document)"
        author      = "struttonpigeon"
        date        = "2026-12-20"
        modified    = "2026-12-20"
        version     = "1"
        reference   = "https://www.cobaltstrike.com/blog/cobalt-strike-411-shh-beacon-is-sleeping"
        validation  = "4 real samples (CS 4.11 x64 stageless, lab) with byte-identical loaders; see samples/known_hashes.txt"
        mitre_attack = "S0154, T1027"
        severity    = "high"
        tlp         = "clear"

    strings:
        /* [sample] 29 bytes at loader offset 0xD29, identical in all
           four x64 samples: mov ebx,0x17751011 (hash seed); mov rdx,rdi;
           mov r12,rdi; call get-char; ror ebx,13; movsx ecx,al;
           cmp al,'a'; jl +3; add ebx,-0x20.
           The entry prologue is NOT used here: as plain bytes it is an
           ordinary compiler prologue and would match Base64 of benign
           programs. The call displacement is fixed because the loader
           is static. */
        $seed_and_hash_loop = "\xbb\x11\x10\x75\x17\x48\x8b\xd7\x4c\x8b\xe7\xe8\x83\x06\x00\x00\xc1\xcb\x0d\x0f\xbe\xc8\x3c\x61\x7c\x03\x83\xc3\xe0" base64 base64wide

    condition:
        $seed_and_hash_loop
}


rule CobaltStrike_PrependLoader_x86 : core
{
    meta:
        description = "Cobalt Strike 4.11+ prepended x86 loader code, raw or as plain Base64 text"
        author      = "struttonpigeon"
        date        = "2026-12-20"
        modified    = "2026-12-20"
        version     = "1"
        reference   = "https://www.cobaltstrike.com/blog/cobalt-strike-411-shh-beacon-is-sleeping"
        validation  = "2 real samples (CS 4.11 x86 stageless, lab) with byte-identical loaders; see samples/known_hashes.txt."
        mitre_attack = "S0154, T1620, T1027"
        severity    = "high"
        tlp         = "clear"

    strings:
        /* [sample] Entry: frame, align, two calls to position helpers. */
        $entry = { 55 8B EC 83 E4 F8 81 EC ?? ?? 00 00 53 56 57 E8 ?? ?? 00 00 83 E8 0E 89 44 24 40 E8 }

        /* [sample] mov esi,0x17751011 (same seed as x64) ... ror esi,13;
           movsx ecx,al; cmp al,'a'; jl +3; add esi,-0x20 */
        $hash = { BE 11 10 75 17 8B 4D 08 03 FA 8B D7 8B DF E8 ?? ?? 00 00 C1 CE 0D 0F BE C8 3C 61 7C 03 83 C6 E0 }

        /* [sample] Builds "0F 34 C3" (sysenter; ret) on the stack. */
        $sys_stub = { 66 C7 45 FC 0F 34 C6 45 FE C3 }

        /* [sample] $hash with the sample's call displacement, as Base64. */
        $hash_b64 = "\xbe\x11\x10\x75\x17\x8b\x4d\x08\x03\xfa\x8b\xd7\x8b\xdf\xe8\x41\x06\x00\x00\xc1\xce\x0d\x0f\xbe\xc8\x3c\x61\x7c\x03\x83\xc6\xe0" base64 base64wide

    condition:
        $hash or ($entry and $sys_stub) or $hash_b64
}


rule CobaltStrike_Beacon_Image_Unmasked : hunt
{
    meta:
        description = "Unmasked Beacon image: default magic_mz header and Beacon's own format strings — memory, dumps and decoded payloads"
        author      = "struttonpigeon"
        date        = "2026-12-19"
        modified    = "2026-12-19"
        version     = "1"
        reference   = "https://www.elastic.co/blog/detecting-cobalt-strike-with-memory-signatures"
        validation  = "Matches 2 real unmasked samples (CS 4.11 x64, lab). All $fmt_* strings present in one; the other's profile rewrote $fmt_as and $fmt_date. $mz_boot_* not sample-verified"
        mitre_attack = "S0154"
        severity    = "high"
        tlp         = "clear"

    strings:
        /* [sample] x64 default magic_mz "MZAR" on an otherwise normal DOS
           header (the loader is prepended, so no bootstrap code here). */
        $mz_prepend = { 4D 5A 41 52 03 00 00 00 04 00 00 00 FF FF 00 00 B8 00 00 00 00 00 00 00 40 }

        /* [public] Pre-4.11 stageless: bootstrap code inside the DOS header. */
        $mz_boot_x64 = { 4D 5A 41 52 55 48 89 E5 48 81 EC 20 00 00 00 48 8D 1D EA FF FF FF }
        $mz_boot_x86 = { 4D 5A E8 00 00 00 00 5B 89 DF 52 45 55 89 E5 }

        /* [sample] Beacon format strings. A malleable profile's strrep
           can rewrite any of them, hence "3 of". */
        $fmt_as     = "%s as %s\\%s: %d" ascii
        $fmt_admin  = "%s (admin)" ascii
        $fmt_date   = "%02d/%02d/%02d %02d:%02d:%02d" ascii
        $fmt_clen   = "Content-Length: %d" ascii
        $fmt_200    = "HTTP/1.1 200 OK" ascii
        $fmt_native = "sysnative" ascii

    condition:
        (any of ($mz_*) and 2 of ($fmt_*)) or
        ($fmt_as and 3 of ($fmt_admin, $fmt_date, $fmt_clen, $fmt_200, $fmt_native))
}
