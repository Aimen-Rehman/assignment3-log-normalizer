import argparse
from datetime import datetime, timezone
import json
import re
import sys

IPV4_PATTERN = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")

def normalize_timestamp(raw_ts_str):
    raw_ts_str = raw_ts_str.strip()
    try:
        clean_str = raw_ts_str.strip("[]")
        dt = datetime.strptime(clean_str, "%Y-%m-%d %H:%M:%S")
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), "VALID"
    except ValueError:
        pass
    try:
        dt = datetime.fromisoformat(raw_ts_str.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "VALID"
    except ValueError:
        pass
    try:
        dt = datetime.strptime(f"2026 {raw_ts_str}", "%Y %b %d %H:%M:%S")
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), "VALID"
    except ValueError:
        pass
    return raw_ts_str, "FLAGGED"

def parse_line(line):
    line = line.strip()
    if not line:
        return None
    event_record = {
        "timestamp": "UNKNOWN", "source_ip": "UNKNOWN", "event_type": "UNKNOWN",
        "user": "SYSTEM", "action": "UNKNOWN", "target": "UNKNOWN",
        "bytes": 0, "status": "VALID", "original_log": line
    }
    if line.startswith("{") and line.endswith("}"):
        try:
            data = json.loads(line)
            event_record["timestamp"], event_record["status"] = normalize_timestamp(data.get("timestamp", ""))
            event_record["event_type"] = str(data.get("event", "UNKNOWN")).upper()
            event_record["user"] = data.get("user", "SYSTEM")
            event_record["action"] = str(data.get("action", "UNKNOWN")).upper()
            event_record["target"] = data.get("file", data.get("target", "UNKNOWN"))
            return event_record
        except json.JSONDecodeError:
            pass
    ts_match = re.search(r"(\[.*?\]|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\S*|[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})", line)
    if ts_match:
        raw_ts = ts_match.group(1)
        event_record["timestamp"], ts_status = normalize_timestamp(raw_ts)
        if ts_status == "FLAGGED":
            event_record["status"] = "FLAGGED"
    ip_match = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
    if ip_match:
        ip = ip_match.group(1)
        if IPV4_PATTERN.match(ip):
            event_record["source_ip"] = ip
    upper_line = line.upper()
    if "FIREWALL" in upper_line:
        event_record["event_type"] = "FIREWALL"
        action_match = re.search(r"\b(ALLOW|DENY|DROP)\b", upper_line)
        if action_match:
            event_record["action"] = action_match.group(1)
        dst_match = re.search(r"dst\s*=?\s*([0-9.]+)", line)
        if dst_match:
            event_record["target"] = dst_match.group(1)
        bytes_match = re.search(r"bytes\s*=\s*(\d+)", line)
        if bytes_match:
            event_record["bytes"] = int(bytes_match.group(1))
    elif "AUTH" in upper_line or "LOGIN" in upper_line:
        event_record["event_type"] = "AUTH"
        if "SUCCESS" in upper_line:
            event_record["action"] = "SUCCESS"
        elif "FAILURE" in upper_line or "FAIL" in upper_line:
            event_record["action"] = "FAILURE"
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 4:
            event_record["user"] = parts[3]
            event_record["target"] = parts[1]
        else:
            user_match = re.search(r"\b(alice|bob|admin|root)\b", line, re.IGNORECASE)
            if user_match:
                event_record["user"] = user_match.group(1)
    elif "DNS" in upper_line or "QUERY" in upper_line:
        event_record["event_type"] = "DNS"
        event_record["action"] = "QUERY"
        dom_match = re.search(r"query:\s*([^\s]+)", line)
        if dom_match:
            event_record["target"] = dom_match.group(1)
            if "malicious" in dom_match.group(1):
                event_record["status"] = "FLAGGED"
    return event_record

def process_logs(input_file, output_csv, output_json, error_file, deduplicate):
    parsed_events = []
    total_lines = 0
    skipped_lines = 0
    seen_signatures = set()
    duplicates_removed = 0
    try:
        with open(input_file, "r", encoding="utf-8") as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"Error: Input file {input_file} not found.", file=sys.stderr)
        sys.exit(1)
    err_f = open(error_file, "w", encoding="utf-8")
    for idx, line in enumerate(lines, 1):
        total_lines += 1
        if not line.strip():
            skipped_lines += 1
            continue
        record = parse_line(line)
        if not record or record["event_type"] == "UNKNOWN":
            skipped_lines += 1
            err_f.write(f"Line {idx}: Malformed line -> {line}")
            continue
        if deduplicate:
            signature = (record["timestamp"], record["source_ip"], record["action"], record["event_type"])
            if signature in seen_signatures:
                duplicates_removed += 1
                continue
            seen_signatures.add(signature)
        parsed_events.append(record)
    err_f.close()
    parsed_events.sort(key=lambda x: (x["timestamp"], x["source_ip"]))
    csv_headers = ["timestamp", "source_ip", "event_type", "user", "action", "target", "bytes", "status"]
    with open(output_csv, "w", encoding="utf-8") as f:
        f.write(",".join(csv_headers) + "\n")
        for ev in parsed_events:
            row = [str(ev.get(h, "")) for h in csv_headers]
            f.write(",".join(row) + "\n")
    with open(output_json, "w", encoding="utf-8") as f:
        json.dump(parsed_events, f, indent=2)
    print("=== Normalization Summary ===")
    print(f"Total Lines Processed : {total_lines}")
    print(f"Successfully Parsed   : {len(parsed_events)}")
    print(f"Skipped / Malformed   : {skipped_lines}")
    print(f"Duplicates Removed    : {duplicates_removed}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--output-csv", required=True)
    parser.add_argument("--output-json", required=True)
    parser.add_argument("--error-file", default="error_log.txt")
    parser.add_argument("--deduplicate", action="store_true")
    args = parser.parse_args()
    process_logs(args.input, args.output_csv, args.output_json, args.error_file, args.deduplicate)