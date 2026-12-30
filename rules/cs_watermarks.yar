/*
    Beacon setting 37 (0x0025) holds a four-byte big-endian watermark.
    Author: struttonpigeon
    Date: 2026-11-05
    Modified: 2026-12-19

    Every rule in this file anchors the watermark TLV to a verified config
    prefix (settings 1, 2, 3 with one consistent XOR key, see
    cs_beacon_config.yar) and requires the watermark to start within
    4096 bytes after it. In ten real configs (eight public CS 4.2-4.12
    test Beacons and two CS 4.11 lab Beacons) the watermark sat roughly
    1.8 KB to 2 KB into the block, except in one lab Beacon, where it
    was at byte 850.

    The anchor and the watermark are separate strings joined in the
    condition. The previous single-string form with a [0-4042] jump was
    slow on YARA-X for adversarial input (3.2 s for 4 MiB) and repeated
    the 44-byte prefix five times per rule.

    Keys: every single-byte XOR key 0x00-0xFF, so decoded, default-key and
    custom-key configs are all covered by the same rule.

    A standalone watermark TLV is deliberately NOT matched: it is short
    enough to collide with unrelated data.

    A watermark does not establish licensing status or authorization.
*/

rule CobaltStrike_Watermark_Cracked_Common : core
{
    meta:
        description = "Beacon config followed by a well-known cracked/leaked watermark (0x12345678 or 0x5109BF6D), any XOR key"
        author      = "struttonpigeon"
        date        = "2026-11-05"
        modified    = "2026-12-19"
        version     = "3"
        reference   = "https://michaelkoczwara.medium.com/cobalt-strike-watermark-analysis-bc0aecec28cd"
        mitre_attack = "S0154"
        severity    = "critical"
        tlp         = "clear"

    strings:
        $s1 = "\x00\x01\x00\x01\x00\x02\x00" xor(0x00-0xff)
        $s2 = "\x00\x02\x00\x01\x00\x02" xor(0x00-0xff)
        $s3 = "\x00\x03\x00\x02\x00\x04" xor(0x00-0xff)

        /* 305419896 (0x12345678) and 1359593325 (0x5109BF6D) */
        $wm_a = "\x00\x25\x00\x02\x00\x04\x12\x34\x56\x78" xor(0x00-0xff)
        $wm_b = "\x00\x25\x00\x02\x00\x04\x51\x09\xbf\x6d" xor(0x00-0xff)

    condition:
        #s1 < 256 and
        for any i in (1..#s1) : (
            $s2 at @s1[i] + 8 and $s3 at @s1[i] + 16 and
            uint8(@s1[i]) == uint8(@s1[i] + 8) and
            uint8(@s1[i]) == uint8(@s1[i] + 16) and
            for any of ($wm_*) : ( $ in (@s1[i] + 26 .. @s1[i] + 4096) )
        )
}


rule CobaltStrike_Watermark_Zero : hunt
{
    meta:
        description = "Beacon config followed by watermark 0 — trial or unset value; not by itself proof of a cracked build"
        author      = "struttonpigeon"
        date        = "2026-11-10"
        modified    = "2026-12-19"
        version     = "2"
        reference   = "https://michaelkoczwara.medium.com/cobalt-strike-watermark-analysis-bc0aecec28cd"
        mitre_attack = "S0154"
        severity    = "high"
        tlp         = "clear"

    strings:
        $s1 = "\x00\x01\x00\x01\x00\x02\x00" xor(0x00-0xff)
        $s2 = "\x00\x02\x00\x01\x00\x02" xor(0x00-0xff)
        $s3 = "\x00\x03\x00\x02\x00\x04" xor(0x00-0xff)

        $wm0 = "\x00\x25\x00\x02\x00\x04\x00\x00\x00\x00" xor(0x00-0xff)

    condition:
        #s1 < 256 and
        for any i in (1..#s1) : (
            $s2 at @s1[i] + 8 and $s3 at @s1[i] + 16 and
            uint8(@s1[i]) == uint8(@s1[i] + 8) and
            uint8(@s1[i]) == uint8(@s1[i] + 16) and
            $wm0 in (@s1[i] + 26 .. @s1[i] + 4096)
        )
}


rule CobaltStrike_Watermark_Setting_Present : hunt
{
    meta:
        description = "Watermark field near a Beacon config prefix, any XOR key — scan with -s and XOR the four value bytes with the key to read it"
        author      = "struttonpigeon"
        date        = "2026-11-05"
        modified    = "2026-12-19"
        version     = "3"
        reference   = "https://github.com/Sentinel-One/CobaltStrikeParser"
        mitre_attack = "S0154"
        severity    = "medium"
        tlp         = "clear"

    strings:
        $s1 = "\x00\x01\x00\x01\x00\x02\x00" xor(0x00-0xff)
        $s2 = "\x00\x02\x00\x01\x00\x02" xor(0x00-0xff)
        $s3 = "\x00\x03\x00\x02\x00\x04" xor(0x00-0xff)

        $wm = "\x00\x25\x00\x02\x00\x04" xor(0x00-0xff)

    condition:
        #s1 < 256 and
        for any i in (1..#s1) : (
            $s2 at @s1[i] + 8 and $s3 at @s1[i] + 16 and
            uint8(@s1[i]) == uint8(@s1[i] + 8) and
            uint8(@s1[i]) == uint8(@s1[i] + 16) and
            $wm in (@s1[i] + 26 .. @s1[i] + 4096)
        )
}
