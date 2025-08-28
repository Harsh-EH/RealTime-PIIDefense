#!/usr/bin/env python3
import csv, json, re, sys, ast

# ======================
# Regex Definitions
# ======================
PHONE_RE = re.compile(r'^\d{10}$')
AADHAR_RE = re.compile(r'^\d{12}$')
PASSPORT_RE = re.compile(r'^[A-Z][0-9]{7}$')
UPI_RE = re.compile(r'^[a-zA-Z0-9.\-_]{2,}@[a-zA-Z]{2,}$')

# ======================
# Masking Functions
# ======================
def mask_value(key, value):
    val = str(value)

    if PHONE_RE.fullmatch(val):
        return val[:2] + "XXXXXX" + val[-2:]

    if AADHAR_RE.fullmatch(val):
        return "XXXX XXXX XXXX"

    if PASSPORT_RE.fullmatch(val):
        return val[0] + "XXXXXXX"

    if UPI_RE.fullmatch(val):
        parts = val.split("@")
        return parts[0][0] + "XXX@" + parts[1]

    if key == "name":
        parts = val.split()
        return " ".join([p[0] + "XXX" for p in parts])

    if key == "email" and "@" in val:
        local, domain = val.split("@", 1)
        return local[:2] + "XXX@" + domain

    if key in ["address", "ip_address", "device_id"]:
        return "[REDACTED_PII]"

    return val

# ======================
# PII Detection & Redaction
# ======================
def detect_and_redact(row):
    json_str = row.get("Data_json") or row.get("data_json") or "{}"

    # Parse JSON robustly
    try:
        data = json.loads(json_str)
    except Exception:
        try:
            data = ast.literal_eval(json_str)
        except Exception:
            data = {}

    pii_detected = False
    pii_combinatorial = 0
    combinatorial_keys = ["name", "email", "address", "ip_address", "device_id"]

    # Work on a copy so we can rollback if needed
    redacted_data = dict(data)

    for key, value in data.items():
        if not value:
            continue
        val = str(value)

        # Standalone PII check
        if PHONE_RE.fullmatch(val) or AADHAR_RE.fullmatch(val) or PASSPORT_RE.fullmatch(val) or UPI_RE.fullmatch(val):
            pii_detected = True
            redacted_data[key] = mask_value(key, val)

        # Combinatorial candidates
        elif key in combinatorial_keys:
            pii_combinatorial += 1
            redacted_data[key] = mask_value(key, val)

    # Apply combinatorial rule
    if pii_combinatorial >= 2:
        pii_detected = True
    elif pii_combinatorial == 1:
        # Rollback to original value (avoid false positive)
        redacted_data = dict(data)

    return json.dumps(redacted_data), pii_detected

# ======================
# Main Function
# ======================
def main():
    if len(sys.argv) < 2:
        print("Usage: python3 detector_full_candidate_name.py <input_csv>")
        sys.exit(1)

    infile = sys.argv[1]
    outfile = "redacted_output_candidate_full_name.csv"

    with open(infile, newline="", encoding="utf-8") as fin, \
         open(outfile, "w", newline="", encoding="utf-8") as fout:

        reader = csv.DictReader(fin)
        writer = csv.writer(fout)
        writer.writerow(["record_id", "redacted_data_json", "is_pii"])

        for row in reader:
            redacted_json, is_pii = detect_and_redact(row)
            writer.writerow([row["record_id"], redacted_json, str(is_pii)])

    print(f"[+] Output written to {outfile}")

# ======================
if __name__ == "__main__":
    main()
