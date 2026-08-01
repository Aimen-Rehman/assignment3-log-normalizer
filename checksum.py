import argparse
from datetime import datetime, timezone
import hashlib
import os
import sys

def calculate_hashes(file_path):
    if not os.path.exists(file_path):
        return None, None
    sha256_hash = hashlib.sha256()
    md5_hash = hashlib.md5()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
            md5_hash.update(byte_block)
    return md5_hash.hexdigest(), sha256_hash.hexdigest()

def generate_checksums():
    files_to_check = [
        "sample_mixed_logs.txt",
        "sample_clean.csv",
        "sample_clean.json",
    ]
    output_lines = []
    timestamp = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    for fname in files_to_check:
        md5, sha256 = calculate_hashes(fname)
        if md5 and sha256:
            output_lines.append(f"File: {fname}")
            output_lines.append(f"MD5: {md5}")
            output_lines.append(f"SHA256: {sha256}")
            output_lines.append(f"Generated: {timestamp}\n")
    with open("checksums.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(output_lines))
    print("Checksums successfully written to checksums.txt")

if __name__ == "__main__":
    generate_checksums()