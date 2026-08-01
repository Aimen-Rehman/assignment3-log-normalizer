import filecmp
import subprocess
import sys

def run_test():
    print("Running Reproducibility Test...")
    cmd1 = [
        sys.executable, "normalizer.py",
        "--input", "sample_mixed_logs.txt",
        "--output-csv", "run1_csv.csv",
        "--output-json", "run1_json.json",
        "--deduplicate"
    ]
    subprocess.run(cmd1, check=True)

    cmd2 = [
        sys.executable, "normalizer.py",
        "--input", "sample_mixed_logs.txt",
        "--output-csv", "run2_csv.csv",
        "--output-json", "run2_json.json",
        "--deduplicate"
    ]
    subprocess.run(cmd2, check=True)

    csv_match = filecmp.cmp("run1_csv.csv", "run2_csv.csv", shallow=False)
    json_match = filecmp.cmp("run1_json.json", "run2_json.json", shallow=False)

    if csv_match and json_match:
        print("PASS: Both execution runs produced identical output files.")
        sys.exit(0)
    else:
        print("FAIL: Output files differ between runs.")
        sys.exit(1)

if __name__ == "__main__":
    run_test()