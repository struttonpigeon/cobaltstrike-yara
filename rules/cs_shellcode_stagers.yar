/*
    Cobalt Strike / block_api-style shellcode hunting indicators
    Author: struttonpigeon
    Date: 2026-11-05
    Modified: 2026-11-10

    These byte layouts are shared with Metasploit and other block_api users.
    They do not establish Cobalt Strike attribution or malicious intent.

    The ordered sequence includes prologue, PEB-walk fragment and ROR-13.
    Each intervening gap is independently 0..128 bytes.

    x86: FC = CLD; E8 ?? 00 00 00 = CALL with small displacement.
    PEB variants clear EAX (MSF: 31 C0) or EDX (CS: 31 D2), then
    read FS:[reg+30h], Ldr, InMemoryOrderModuleList.
    C1 CF 0D = ROR EDI,13.

    x64: FC = CLD; 48 83 E4 F0 = AND RSP,-16; E8 has four displacement bytes.
    PEB reads GS:[RDX+60h], Ldr, InMemoryOrderModuleList.
    41 C1 C9 0D = ROR R9D,13.

    VALIDATION. All five rules match real CS 4.11 HTTP stagers (x64 and
    x86, lab; see samples/known_hashes.txt). Hex-text and C-array forms
    are not covered.

    Raw variants anchor at offset zero. Embedded variants accept any
    complete sequence starting after zero.
*/

rule BlockApi_Shellcode_Stager_x86 : hunt
{
    meta:
        description = "Ordered x86 block_api-style bytes at offset zero; shared hunting evidence"
        author      = "struttonpigeon"
        date        = "2026-11-05"
        modified    = "2026-11-10"
        reference   = "https://thedfirreport.com/2021/08/29/cobalt-strike-a-defenders-guide/"
        shared_with = "Metasploit and other block_api users"
        mitre_attack = "T1620, T1106"
        severity    = "medium"
        tlp         = "clear"

    strings:
        $sequence = {
            FC E8 ?? 00 00 00
            [0-128]
            60 89 E5 (31 C0 64 8B 50 30 | 31 D2 64 8B 52 30)
            8B 52 0C 8B 52 14
            [0-128]
            C1 CF 0D
        }

    condition:
        $sequence at 0
}


rule BlockApi_Shellcode_Stager_x64 : hunt
{
    meta:
        description = "Ordered x64 block_api-style bytes at offset zero; shared hunting evidence"
        author      = "struttonpigeon"
        date        = "2026-11-05"
        modified    = "2026-11-10"
        reference   = "https://thedfirreport.com/2021/08/29/cobalt-strike-a-defenders-guide/"
        shared_with = "Metasploit and other block_api users"
        mitre_attack = "T1620, T1106"
        severity    = "medium"
        tlp         = "clear"

    strings:
        $sequence = {
            FC 48 83 E4 F0 E8 ?? ?? ?? ??
            [0-128]
            65 48 8B 52 60 48 8B 52 18 48 8B 52 20
            [0-128]
            41 C1 C9 0D
        }

    condition:
        $sequence at 0
}


rule BlockApi_Shellcode_Stager_x86_Embedded : hunt
{
    meta:
        description = "Ordered x86 block_api-style bytes at a nonzero offset; shared hunting evidence"
        author      = "struttonpigeon"
        date        = "2026-11-05"
        modified    = "2026-11-10"
        reference   = "https://thedfirreport.com/2021/08/29/cobalt-strike-a-defenders-guide/"
        shared_with = "Metasploit and other block_api users"
        mitre_attack = "T1620, T1106"
        severity    = "medium"
        tlp         = "clear"

    strings:
        $sequence = {
            FC E8 ?? 00 00 00
            [0-128]
            60 89 E5 (31 C0 64 8B 50 30 | 31 D2 64 8B 52 30)
            8B 52 0C 8B 52 14
            [0-128]
            C1 CF 0D
        }

    condition:
        /* Match offsets are reported in ascending order, so the last
           match is at a nonzero offset iff any match is. O(1), unlike a
           loop over every match (yara-x: potentially_slow_loop). */
        @sequence[#sequence] > 0
}


rule BlockApi_Shellcode_Stager_x64_Embedded : hunt
{
    meta:
        description = "Ordered x64 block_api-style bytes at a nonzero offset; shared hunting evidence"
        author      = "struttonpigeon"
        date        = "2026-11-05"
        modified    = "2026-11-10"
        reference   = "https://thedfirreport.com/2021/08/29/cobalt-strike-a-defenders-guide/"
        shared_with = "Metasploit and other block_api users"
        mitre_attack = "T1620, T1106"
        severity    = "medium"
        tlp         = "clear"

    strings:
        $sequence = {
            FC 48 83 E4 F0 E8 ?? ?? ?? ??
            [0-128]
            65 48 8B 52 60 48 8B 52 18 48 8B 52 20
            [0-128]
            41 C1 C9 0D
        }

    condition:
        /* Match offsets are reported in ascending order, so the last
           match is at a nonzero offset iff any match is. O(1), unlike a
           loop over every match (yara-x: potentially_slow_loop). */
        @sequence[#sequence] > 0
}

rule BlockApi_Shellcode_Stager_Encoded : hunt
{
    meta:
        description = "block_api stager PEB-walk bytes in the encodings script loaders carry them in: Base64, XOR 0x23 (Cobalt Strike payload.ps1), XOR 0x23 then Base64"
        author      = "struttonpigeon"
        date        = "2026-12-19"
        modified    = "2026-12-19"
        version     = "1"
        reference   = "https://thedfirreport.com/2021/08/29/cobalt-strike-a-defenders-guide/"
        shared_with = "Metasploit and other block_api users (the XOR 0x23 forms are Cobalt Strike's PowerShell template encoding)"
        mitre_attack = "T1027, T1059.001"
        severity    = "medium"
        tlp         = "clear"

    strings:
        /* The 22-23 fixed bytes that follow the opening CALL:
           x64: push r9..rsi; xor rdx,rdx; mov rdx,gs:[rdx+60h]; Ldr; list
           x86: pushad; mov ebp,esp; xor edx,edx; mov edx,fs:[edx+30h]; ... */
        $x64_b64 = "\x41\x51\x41\x50\x52\x51\x56\x48\x31\xd2\x65\x48\x8b\x52\x60\x48\x8b\x52\x18\x48\x8b\x52\x20" base64 base64wide
        $x86_b64 = "\x60\x89\xe5\x31\xd2\x64\x8b\x52\x30\x8b\x52\x0c\x8b\x52\x14\x8b\x72\x28\x0f\xb7\x4a\x26" base64 base64wide

        /* The same bytes XORed with 0x23, raw and Base64 */
        $x64_x35 = { 62 72 62 73 71 72 75 6B 12 F1 46 6B A8 71 43 6B A8 71 3B 6B A8 71 03 }
        $x86_x35 = { 43 AA C6 12 F1 47 A8 71 13 A8 71 2F A8 71 37 A8 51 0B 2C 94 69 05 }
        $x64_x35_b64 = "\x62\x72\x62\x73\x71\x72\x75\x6b\x12\xf1\x46\x6b\xa8\x71\x43\x6b\xa8\x71\x3b\x6b\xa8\x71\x03" base64 base64wide
        $x86_x35_b64 = "\x43\xaa\xc6\x12\xf1\x47\xa8\x71\x13\xa8\x71\x2f\xa8\x71\x37\xa8\x51\x0b\x2c\x94\x69\x05" base64 base64wide

    condition:
        any of them
}

/*
    The raw and _Embedded rules above were named
    CobaltStrike_Shellcode_Stager_* until 2026-12-19. They match block_api shellcode from any framework, so the
    name and the "high" severity overstated what a match means.

    CobaltStrike_Shellcode_Stager_Generic was removed on 2026-11-10.
    It required a plaintext "wininet" string, plaintext WinInet API names
    and one exact User-Agent, but default stagers resolve APIs by hash
    and their User-Agent varies, so it could essentially never match.
*/
