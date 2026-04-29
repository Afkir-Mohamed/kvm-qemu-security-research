#!/usr/bin/env python3
"""
Generate seed ethernet frames for fuzzing libslirp's IP stack.
We create several packet types to give AFL++ good starting coverage:
  - A basic ICMP ping (exercises basic IP parsing)
  - A fragmented IP packet (exercises ip_reass() — the CVE-2019-14378 path)
  - A UDP packet (exercises UDP parsing)
  - A TCP SYN packet (exercises TCP state machine entry)
"""
import struct
import os

def checksum(data):
    """
    Standard internet checksum (RFC 1071).
    Used in IP and ICMP headers to detect corruption.
    Sum all 16-bit words, fold carry bits back in, return one's complement.
    """
    if len(data) % 2:
        data += b'\x00'
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i+1]
    s = (s >> 16) + (s & 0xffff)
    s += (s >> 16)
    return ~s & 0xffff

def eth_header(ethertype=0x0800):
    """
    14-byte ethernet header.
    dst MAC (6) + src MAC (6) + ethertype (2).
    0x0800 = IPv4, which is what slirp_input() expects to see.
    """
    dst = b'\x52\x55\x0a\x00\x02\x02'  # QEMU's default host MAC
    src = b'\x52\x54\x00\x12\x34\x56'  # Guest MAC
    return dst + src + struct.pack('!H', ethertype)

def ip_header(proto, src, dst, payload_len,
              frag_offset=0, more_frags=False, ip_id=0x1234):
    """
    20-byte IPv4 header.
    frag_offset: offset in 8-byte units (IP fragmentation)
    more_frags:  MF flag — tells receiver more fragments are coming
    These two fields are what ip_reass() processes — exactly the
    code path where CVE-2019-14378 lived.
    """
    flags = 0x2000 if more_frags else 0x0000
    flags_offset = flags | (frag_offset & 0x1fff)
    total_len = 20 + payload_len
    header = struct.pack('!BBHHHBBH4s4s',
        0x45,           # Version=4, IHL=5 (20 bytes, no options)
        0,              # DSCP/ECN
        total_len,
        ip_id,
        flags_offset,
        64,             # TTL
        proto,          # Protocol (1=ICMP, 6=TCP, 17=UDP)
        0,              # Checksum placeholder
        src, dst
    )
    csum = checksum(header)
    # Re-pack with correct checksum inserted at byte offset 10
    return header[:10] + struct.pack('!H', csum) + header[12:]

def write_seed(filename, data):
    path = os.path.join('seeds', filename)
    with open(path, 'wb') as f:
        f.write(data)
    print(f'  Written {path} ({len(data)} bytes)')

src_ip = b'\x0a\x00\x02\x0f'  # 10.0.2.15 — guest IP
dst_ip = b'\x0a\x00\x02\x02'  # 10.0.2.2  — host/gateway IP

print('Generating seeds...')

# ── Seed 1: ICMP Echo Request (ping) ────────────────────────────────────────
# Exercises basic IP parsing and ICMP handler.
# Simple, valid packet — good baseline for AFL++ to mutate from.
icmp_payload = b'Hello fuzzer!'
icmp = struct.pack('!BBHHH',
    8,    # Type 8 = Echo Request
    0,    # Code
    0,    # Checksum placeholder
    1,    # Identifier
    1     # Sequence number
) + icmp_payload
icmp = icmp[:2] + struct.pack('!H', checksum(icmp)) + icmp[4:]
ip  = ip_header(1, src_ip, dst_ip, len(icmp))
write_seed('icmp_ping.bin', eth_header() + ip + icmp)

# ── Seed 2: First fragment of a fragmented IP packet ────────────────────────
# This is the most important seed — it exercises ip_reass(), the function
# containing CVE-2019-14378. more_frags=True sets the MF flag telling
# the receiver to expect more fragments.
frag1_payload = b'A' * 24   # First 24 bytes of data
ip_frag1 = ip_header(17, src_ip, dst_ip, len(frag1_payload),
                     frag_offset=0, more_frags=True, ip_id=0xabcd)
write_seed('ip_frag_first.bin', eth_header() + ip_frag1 + frag1_payload)

# ── Seed 3: Second (final) fragment ─────────────────────────────────────────
# frag_offset=3 means this data starts at byte offset 24 (3 * 8 = 24).
# more_frags=False means this is the last fragment.
# Together with seed 2, this represents a complete fragmented datagram.
frag2_payload = b'B' * 16
ip_frag2 = ip_header(17, src_ip, dst_ip, len(frag2_payload),
                     frag_offset=3, more_frags=False, ip_id=0xabcd)
write_seed('ip_frag_last.bin', eth_header() + ip_frag2 + frag2_payload)

# ── Seed 4: UDP packet ───────────────────────────────────────────────────────
# Exercises UDP parsing path. Simple 8-byte UDP header + payload.
udp_payload = b'UDP test payload'
udp = struct.pack('!HHHH',
    12345,            # Source port
    53,               # Destination port (DNS — slirp handles this)
    8 + len(udp_payload),
    0                 # Checksum (0 = disabled for UDP)
) + udp_payload
ip_udp = ip_header(17, src_ip, dst_ip, len(udp))
write_seed('udp_packet.bin', eth_header() + ip_udp + udp)

# ── Seed 5: TCP SYN packet ───────────────────────────────────────────────────
# Exercises TCP state machine entry point.
# SYN flag (0x002) initiates a connection — slirp processes this fully.
tcp = struct.pack('!HHIIBBHHH',
    54321,   # Source port
    80,      # Destination port
    0,       # Sequence number
    0,       # Acknowledgment number
    0x50,    # Data offset (5 * 4 = 20 bytes header)
    0x02,    # Flags: SYN
    8192,    # Window size
    0,       # Checksum
    0        # Urgent pointer
)
ip_tcp = ip_header(6, src_ip, dst_ip, len(tcp))
write_seed('tcp_syn.bin', eth_header() + ip_tcp + tcp)

print('Done. Seeds ready for AFL++.')
