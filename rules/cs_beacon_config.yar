/*
    Cobalt Strike — Beacon Configuration Block Detection
    Author:      struttonpigeon
    Date:        2026-11-05
    Modified:    2026-12-19
    Reference:   https://blog.didierstevens.com/2021/11/03/cobalt-strike-decoding/
                 https://github.com/Sentinel-One/CobaltStrikeParser

    Every Cobalt Strike beacon embeds a configuration block that tells it
    where to call home, how often to sleep, which named pipes to use, etc.

    Each config entry follows the TLV layout:
        setting_id (2 bytes, big-endian)
        data_type  (2 bytes): 0x0001 = short, 0x0002 = int, 0x0003 = blob
        length     (2 bytes): byte length of the value field
        value      (variable)

    FIELD ORDER. The block always opens with settings 1 (BeaconType),
    2 (Port) and 3 (SleepTime). What follows differs by build:
        1, 2, 3, 4, 5   MaxGetSize then Jitter (older 4.x builds)
        1, 2, 3, 5, 4   Jitter then MaxGetSize (observed in a CS 4.11
                        x64 stageless Beacon, see samples/known_hashes.txt)
    Earlier versions of these rules required 1-2-3-4-5 and silently missed
    the second layout. Both are accepted now.

    XOR KEY. The block is XORed with one byte. 0x2E is the 4.x default and
    0x69 the 3.x default, but the key is configurable, so
    CobaltStrike_Beacon_Config_XOR accepts every key 0x01-0xFF and checks
    that all five TLV headers use the same one.

    SCOPE: these rules match the serialized TLV config block, as found in
    a decrypted beacon DLL or a memory region still holding that block.
    They do not match (a) the parsed settings table a running beacon
    builds on the heap after reading the config, or (b) payload files
    whose beacon is wrapped in an additional encoding layer (for the 4.11
    prepended loader see cs_prepend_loader.yar, which detects the wrapper
    itself).
*/

rule CobaltStrike_Beacon_Config_Decoded : core
{
    meta:
        description = "Decoded Beacon config prefix: settings 1, 2, 3 followed by 4 and 5 in either order"
        author      = "struttonpigeon"
        date        = "2026-11-05"
        modified    = "2026-12-19"
        version     = "2"
        reference   = "https://github.com/Sentinel-One/CobaltStrikeParser"
        mitre_attack = "S0154"
        severity    = "high"
        tlp         = "clear"

    strings:
        // BeaconType, Port, SleepTime, then MaxGetSize/Jitter in either order.
        $config = {
            00 01 00 01 00 02 00 ??
            00 02 00 01 00 02 ?? ??
            00 03 00 02 00 04 ?? ?? ?? ??
            (
                00 04 00 02 00 04 ?? ?? ?? ?? 00 05 00 01 00 02 |
                00 05 00 01 00 02 ?? ?? 00 04 00 02 00 04
            )
        }

    condition:
        $config
}


rule CobaltStrike_Beacon_Config_XOR : core
{
    meta:
        description = "Beacon config prefix XOR-encoded with any single-byte key (0x2E and 0x69 defaults, and custom keys)"
        author      = "struttonpigeon"
        date        = "2026-12-19"
        modified    = "2026-12-19"
        version     = "1"
        reference   = "https://blog.didierstevens.com/2021/11/03/cobalt-strike-decoding/"
        mitre_attack = "S0154"
        severity    = "high"
        tlp         = "clear"

    strings:
        // TLV headers of settings 1-5. The xor modifier tries every key;
        // the condition then requires the same key throughout, because the
        // first byte of each header is 0x00 XOR key.
        $s1 = "\x00\x01\x00\x01\x00\x02\x00" xor(0x01-0xff)
        $s2 = "\x00\x02\x00\x01\x00\x02" xor(0x01-0xff)
        $s3 = "\x00\x03\x00\x02\x00\x04" xor(0x01-0xff)
        $s4 = "\x00\x04\x00\x02\x00\x04" xor(0x01-0xff)
        $s5 = "\x00\x05\x00\x01\x00\x02" xor(0x01-0xff)

    condition:
        /* The count guard bounds the loop: without it libyara took ~12 s
           per MiB on input made of repeated first-TLV bytes. A real
           dump holds a handful of config blocks at most. */
        #s1 < 256 and
        for any i in (1..#s1) : (
            $s2 at @s1[i] + 8 and
            $s3 at @s1[i] + 16 and
            uint8(@s1[i]) == uint8(@s1[i] + 8) and
            uint8(@s1[i]) == uint8(@s1[i] + 16) and
            uint8(@s1[i]) == uint8(@s1[i] + 26) and
            (
                ($s4 at @s1[i] + 26 and $s5 at @s1[i] + 36 and
                 uint8(@s1[i]) == uint8(@s1[i] + 36)) or
                ($s5 at @s1[i] + 26 and $s4 at @s1[i] + 34 and
                 uint8(@s1[i]) == uint8(@s1[i] + 34))
            )
        )
}


rule CobaltStrike_Beacon_Config_Strings : hunt
{
    meta:
        description = "Plaintext strings commonly found in decoded beacon configs or memory — supporting evidence, not standalone"
        author      = "struttonpigeon"
        date        = "2026-11-05"
        modified    = "2026-12-19"
        version     = "2"
        reference   = "https://thedfirreport.com/2021/08/29/cobalt-strike-a-defenders-guide/"
        mitre_attack = "S0154"
        severity    = "medium"
        tlp         = "clear"

    strings:
        /* Default malleable C2 profile indicators */
        $c2_submit  = "/submit.php" ascii wide
        $c2_visit   = "/visit.js" ascii wide
        $c2_pixel   = "/__utm.gif" ascii wide
        $c2_jquery  = "/jquery-3" ascii wide

        /* Spawnto default values — processes Cobalt Strike injects into */
        $spawn_x86 = "%windir%\\syswow64\\rundll32.exe" ascii wide nocase
        $spawn_x64 = "%windir%\\sysnative\\rundll32.exe" ascii wide nocase

    condition:
        (any of ($spawn_*) and any of ($c2_*)) or
        (CobaltStrike_Beacon_Config_Decoded and any of ($c2_*))
}
