# Hex Dump Viewer
# Format bytes like xxd, search patterns, and profile byte values.
import math
from collections import Counter

def hexdump(data, width=16, group=2):
    lines = []
    for offset in range(0, len(data), width):
        chunk = data[offset:offset + width]
        hex_part = ""
        for i, byte in enumerate(chunk):
            hex_part += f"{byte:02x}"
            if group and (i + 1) % group == 0 and i + 1 < len(chunk):
                hex_part += " "
        hex_part = hex_part.ljust(width * 2 + width // group)
        gutter = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:08x}  {hex_part} |{gutter}|")
    return lines

def find_pattern(data, pattern):
    hits, start = [], 0
    while True:
        idx = data.find(pattern, start)
        if idx == -1:
            return hits
        hits.append(idx)
        start = idx + 1

def entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(-sum((c / total) * math.log2(c / total)
                      for c in counts.values()), 4)

def profile(data):
    counts = Counter(data)
    printable = sum(c for b, c in counts.items() if 32 <= b < 127)
    return {
        "bytes": len(data),
        "unique_bytes": len(counts),
        "printable_percent": round(100 * printable / max(1, len(data)), 1),
        "entropy_bits": entropy(data),
        "most_common": [(hex(b), c) for b, c in counts.most_common(5)],
        "zero_bytes": counts.get(0, 0),
    }

def parse_hex(text):
    cleaned = "".join(text.split()).replace("0x", "")
    if len(cleaned) % 2:
        raise ValueError("hex string must have an even number of digits")
    return bytes.fromhex(cleaned)

def diff_offsets(a, b):
    diffs = []
    for i in range(max(len(a), len(b))):
        ba = a[i] if i < len(a) else None
        bb = b[i] if i < len(b) else None
        if ba != bb:
            diffs.append((i, ba, bb))
    return diffs

def demo_data():
    header = b"\x89PNG\r\n\x1a\n"
    text = b"Shabd Vyas - AI Engineer - shabdvyas.in"
    return header + bytes(range(32)) + text + b"\x00\x00\xff\xfe" + text


def checksums(data):
    # Simple XOR and sum checksums, handy for spotting corruption.
    xor_value = 0
    for byte in data:
        xor_value ^= byte
    return {"xor": hex(xor_value), "sum_mod_256": sum(data) % 256,
            "sum": sum(data)}

def main():
    data = demo_data()
    print("\n".join(hexdump(data)))
    print("\nProfile:", profile(data))
    print("Pattern 'Shabd' at offsets:", find_pattern(data, b"Shabd"))
    print("Parsed hex:", parse_hex("de ad be ef"))
    changed = bytearray(data); changed[10] = 0xAA; changed[40] = 0xBB
    print("Diff offsets:", diff_offsets(data, bytes(changed)))

    print("Checksums:", checksums(data))

if __name__ == "__main__":
    main()
