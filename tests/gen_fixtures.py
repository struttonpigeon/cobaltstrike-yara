#!/usr/bin/env python3
"""Regenerate the synthetic fixtures in test_blobs/.

Usage:  python tests/gen_fixtures.py

Every fixture is deterministic and inert. Nothing here is a working payload:

* Config fixtures are TLV blocks built from the documented layout, in both
  field orders seen in real Beacons (1-2-3-4-5 and 1-2-3-5-4).
* Loader fixtures contain only the short byte sequences the rules match,
  copied from the CS 4.11 lab sample listed in samples/known_hashes.txt and
  separated by filler. They are excerpts, not a loader.
* Text fixtures are negatives that earlier versions of the rules fired on.

Run this after changing a fixture definition, then update
tests/expected.json in the same commit.
"""
import base64
import struct
from pathlib import Path

BLOBS = Path(__file__).resolve().parent.parent / "test_blobs"
XOR35 = 0x23


def xor(data: bytes, key: int) -> bytes:
    return bytes(b ^ key for b in data)


def tlv(setting: int, kind: int, value: bytes) -> bytes:
    return struct.pack(">HHH", setting, kind, len(value)) + value


def short(setting: int, value: int) -> bytes:
    return tlv(setting, 1, struct.pack(">H", value))


def integer(setting: int, value: int) -> bytes:
    return tlv(setting, 2, struct.pack(">I", value))


def blob(setting: int, size: int) -> bytes:
    return tlv(setting, 3, bytes(size))


def config(watermark: int, jitter_first: bool) -> bytes:
    """A 4096-byte config block with realistic field sizes and no C2 data."""
    tail = [integer(4, 1048576), short(5, 0)]
    if jitter_first:
        tail.reverse()
    fields = [short(1, 0), short(2, 80), integer(3, 60000), *tail, short(6, 255)]
    fields += [blob(7, 256), blob(8, 256), blob(9, 128), blob(10, 64)]
    fields += [blob(11, 256), blob(12, 256), blob(13, 256), blob(14, 16)]
    fields += [blob(29, 64), blob(30, 64), blob(15, 128), short(31, 0)]
    fields += [integer(37, watermark), short(38, 0), short(39, 0)]
    return b"".join(fields).ljust(4096, b"\x00")


def mixed_key_config() -> bytes:
    """Each TLV header under a different key: must not match any rule."""
    block = config(0, jitter_first=False)
    return xor(block[:8], 0x2E) + xor(block[8:16], 0x69) + xor(block[16:], 0xCC)


# Byte sequences matched by CobaltStrike_PrependLoader_x64, from the sample.
LOADER_ENTRY = bytes.fromhex(
    "48895c2418555657415441554156415748 8dac2410f3ffff 4881ecf00d0000"
    "e8b0130000 488bd8488d4c246033c033d2 448bf8448bf08bf8448be0 448d4010e8"
)
LOADER_GET_DATA = bytes.fromhex("488d0599130000 48ffc0 c3 cc")
LOADER_HDR_CHECK = bytes.fromhex("418d442401 6641394502 75 0d")
LOADER_HASH_LOOP = bytes.fromhex("c1cb0d 0fbec8 3c61 7c03 83c3e0")


def loader_fragments() -> bytes:
    filler = b"\xcc" * 64
    return filler.join([LOADER_ENTRY, LOADER_GET_DATA, LOADER_HDR_CHECK, LOADER_HASH_LOOP]) + filler


def masked_payload_header() -> bytes:
    length = 0x20000
    key = bytes(range(0x41, 0x61))  # 32 fixed, non-zero key bytes
    header = struct.pack("<IIIIIIIII", 0, 1, 0x64, length, length + 0x30, 1, 0x20, length, length)
    plaintext = bytes(8) + struct.pack("<II", length - 0x10, length - 0x10) + bytes(240)
    masked = bytes(b ^ key[i % 32] for i, b in enumerate(plaintext))
    return b"\x90" * 32 + header + key + masked


def loader_xor35_powershell() -> bytes:
    encoded = base64.b64encode(xor(LOADER_ENTRY + bytes(60), XOR35)).decode()
    return f"[Byte[]]$buf = [System.Convert]::FromBase64String('{encoded}')\n".encode()


LOADER_SEED_AND_HASH_LOOP = bytes.fromhex(
    "bb11107517 488bd7 4c8be7 e883060000 c1cb0d 0fbec8 3c61 7c03 83c3e0"
)


def loader_plain_base64() -> bytes:
    # 16 + 29 + 16 bytes: the excerpt sits at a non-zero Base64 alignment.
    encoded = base64.b64encode(bytes(16) + LOADER_SEED_AND_HASH_LOOP + bytes(16)).decode()
    return f"payload = \"{encoded}\"\n".encode()


def beacon_image_strings() -> bytes:
    dos = bytes.fromhex("4d5a415203000000040000 00ffff0000b8000000 0000000040") + bytes(40)
    strings = [b"%s as %s\\%s: %d", b"%s (admin)", b"%02d/%02d/%02d %02d:%02d:%02d", b"Content-Length: %d"]
    return dos + b"\x00".join(strings) + bytes(64)


# Public block_api reverse-HTTP stager header (x64), as in test_x64_stager.bin.
STAGER_X64 = bytes.fromhex(
    "fc4883e4f0e8c8000000415141505251564831d265488b5260488b5218488b5220"
    "488b7250480fb74a4a4d31c94831c0ac3c617c022c2041c1c90d"
)


def stager_xor35_powershell() -> bytes:
    encoded = base64.b64encode(xor(STAGER_X64, XOR35)).decode()
    return f"$data = '{encoded}'\n".encode()


def artifactkit_xor8_pe() -> bytes:
    """Minimal PE32+ with one .data section laid out like the 4.11 Artifact Kit."""
    section_offset, section_size = 0x200, 0x2000
    key = bytes.fromhex("0102030405060708")
    payload = LOADER_ENTRY + bytes(64)
    masked = bytes(b ^ key[i % 8] for i, b in enumerate(payload))
    data = (
        bytes(0x20)
        + struct.pack("<II", section_offset + 0x38, len(payload))
        + key
        + bytes(8)
        + masked
    ).ljust(section_size, b"\0")
    dos = b"MZ" + bytes(58) + struct.pack("<I", 0x40)
    coff = b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    optional = (
        struct.pack("<HBBIIIII", 0x20B, 14, 0, 0, section_size, 0, 0x1000, 0x1000)
        + struct.pack("<QIIHHHHHHIIIIHHQQQQII", 0x140000000, 0x1000, 0x200, 6, 0, 0, 0,
                      6, 0, 0, 0x4000, 0x200, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
        + bytes(16 * 8)
    )
    section = b".data\0\0\0" + struct.pack(
        "<IIIIIIHHI", section_size, 0x1000, section_size, section_offset, 0, 0, 0, 0, 0xC0000040
    )
    return (dos + coff + optional + section).ljust(section_offset, b"\0") + data


PIPE_NOTE = (
    b"Default Cobalt Strike pipes include msagent_## and postex_####.\n"
    b"Sysmon: <PipeName condition=\"begin with\">\\\\.\\pipe\\msagent_</PipeName>\n"
    b"<PipeName condition=\"begin with\">\\\\.\\pipe\\postex_</PipeName> and MSSE-<n>-server.\n"
)

FIXTURES = {
    "cfg_decoded_order12345_wm_cracked.bin": lambda: config(0x12345678, jitter_first=False),
    "cfg_decoded_order12354_wm_plain.bin": lambda: config(1234567890, jitter_first=True),
    "cfg_xor2e_order12354_wm_plain.bin": lambda: xor(config(1234567890, jitter_first=True), 0x2E),
    "cfg_xor69_order12345_wm_zero.bin": lambda: xor(config(0, jitter_first=False), 0x69),
    "cfg_xorcc_order12354_wm_cracked.bin": lambda: xor(config(0x5109BF6D, jitter_first=True), 0xCC),
    "cfg_mixed_keys_negative.bin": mixed_key_config,
    "loader411_code_fragments.bin": loader_fragments,
    "loader411_masked_payload_header.bin": masked_payload_header,
    "loader411_xor35_powershell.txt": loader_xor35_powershell,
    "loader411_plain_base64.txt": loader_plain_base64,
    "loader411_x86_hash_fragment.bin": lambda: bytes(24) + bytes.fromhex(
        "be11107517 8b4d08 03fa 8bd7 8bdf e841060000 c1ce0d 0fbec8 3c61 7c03 83c6e0"
    ) + bytes(24),
    "artifactkit_xor8_payload.bin": artifactkit_xor8_pe,
    "artifactkit_slot_format.bin": lambda: b"MZ" + bytes(62) + b"%c%c%c%c%c%c%c%c%c%c%c%c%cslot-%d" + bytes(32),
    "beacon_image_strings.bin": beacon_image_strings,
    "stager_x64_xor35_powershell.txt": stager_xor35_powershell,
    "pipe_single_msse.bin": lambda: bytes(32) + b"\\\\.\\pipe\\MSSE-1234-server" + bytes(32),
    "pipe_artifactkit_format.bin": lambda: b"MZ" + bytes(62) + b"MSSE-%d-server" + bytes(32),
    "pipe_names_in_prose_negative.txt": lambda: PIPE_NOTE,
}


def main() -> None:
    BLOBS.mkdir(exist_ok=True)
    for name, build in FIXTURES.items():
        data = build()
        (BLOBS / name).write_bytes(data)
        print(f"{len(data):6d}  {name}")


if __name__ == "__main__":
    main()
