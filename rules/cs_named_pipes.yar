/*
    Cobalt Strike — Named Pipe Detection
    Author:      struttonpigeon
    Date:        2026-11-05
    Modified:    2026-12-19
    Reference:   https://thedfirreport.com/2021/08/29/cobalt-strike-a-defenders-guide/
                 https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/malleable-c2_peer-to-peer.htm

    Cobalt Strike uses named pipes for SMB Beacon peer-to-peer traffic,
    post-exploitation job output, SSH sessions and staging. The default
    names carry a numeric or hex suffix:

        \\.\pipe\MSSE-<digits>-server      Artifact Kit loader (older kits)
        \\.\pipe\msagent_<hex>             SMB Beacon
        \\.\pipe\postex_<hex4>             post-ex jobs
        \\.\pipe\postex_ssh_<hex4>         SSH sessions
        \\.\pipe\status_<hex>              pipe stager

    Matching the name WITH its suffix is what separates a pipe that was
    actually created from text that merely talks about Cobalt Strike.
    The earlier rules matched the bare prefixes and fired on threat-intel
    notes, Sysmon configs, this repository's README and its own rule
    file. They also needed two different names together, so a single
    real pipe name did not match.

    WHERE THESE CAN FIRE: in a beacon DLL the pipe names live inside the
    XOR-encoded config block, and the default Artifact Kit assembles the
    "\\.\pipe\" prefix at runtime, so full names rarely exist in files on
    disk. CobaltStrike_Named_Pipes_Default is mainly useful on memory,
    dumps and logs. CobaltStrike_ArtifactKit_Pipe_Format targets the
    MSSE format string documented for older default Artifact Kits; it is
    file-only (MZ header and size cap), so it does not fire on
    live-process scans, where filesize is undefined. Three real CS 4.11
    default-kit files do NOT contain it: that kit uses a slot-%d format,
    covered by CobaltStrike_ArtifactKit_Slot_Format in cs_artifact_kit.yar.

    A malleable C2 profile can rename every one of these.
*/

rule CobaltStrike_ArtifactKit_Pipe_Format : hunt
{
    meta:
        description = "Older default Artifact Kit pipe-name format string (MSSE-<n>-server) in a PE file; the 4.11 kit uses slot-%d instead"
        author      = "struttonpigeon"
        date        = "2026-11-10"
        modified    = "2026-12-19"
        version     = "2"
        reference   = "https://thedfirreport.com/2021/08/29/cobalt-strike-a-defenders-guide/"
        mitre_attack = "S0154, T1559"
        severity    = "high"
        tlp         = "clear"

    strings:
        $fmt = "MSSE-%d-server" ascii wide

    condition:
        uint16(0) == 0x5A4D and filesize < 10MB and $fmt
}


rule CobaltStrike_Named_Pipes_Default : hunt
{
    meta:
        description = "A default Cobalt Strike named pipe with its numeric/hex suffix, in memory, dumps or logs"
        author      = "struttonpigeon"
        date        = "2026-11-05"
        modified    = "2026-12-19"
        version     = "3"
        reference   = "https://thedfirreport.com/2021/08/29/cobalt-strike-a-defenders-guide/"
        mitre_attack = "S0154, T1559, T1021.002"
        severity    = "medium"
        tlp         = "clear"

    strings:
        $pipe_msse    = /\\\\\.\\pipe\\MSSE-[0-9]{1,5}-server/ ascii wide nocase
        $pipe_msagent = /\\\\\.\\pipe\\msagent_[0-9a-f]{1,4}/ ascii wide nocase
        $pipe_postex  = /\\\\\.\\pipe\\postex_(ssh_)?[0-9a-f]{4}/ ascii wide nocase
        /* "status_" is a plausible name for unrelated software, so it
           only counts alongside one of the others. */
        $pipe_status  = /\\\\\.\\pipe\\status_[0-9a-f]{1,4}/ ascii wide nocase

    condition:
        /* No filesize cap: this rule targets memory, and filesize is
           undefined when scanning a running process. */
        any of ($pipe_msse, $pipe_msagent, $pipe_postex) or
        ($pipe_status and 2 of them)
}
