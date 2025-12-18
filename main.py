import os
import csv
import shutil
import yara   # pip install yara-python

USB_MOUNT = "/home/alo/Desktop/oxygen"   # change to E:\\ on Windows or actual mount
RULES_FILE = "/home/alo/Desktop/yara_rules/packages/full/yara-rules-full.yar"
REPORT_CSV = "yara_report.csv"
QUARANTINE_DIR = "" #"./quarantine"  # set None to disable quarantine
SKIP_EXT = {}  # '.lnk' optional to skip link files

def main():
    rules = yara.compile(RULES_FILE)
    os.makedirs(os.path.dirname(REPORT_CSV) or ".", exist_ok=True)
    if QUARANTINE_DIR:
        os.makedirs(QUARANTINE_DIR, exist_ok=True)

    with open(REPORT_CSV, 'w', newline='', encoding='utf-8') as csvf:
        writer = csv.DictWriter(csvf, fieldnames=['filepath','rule','meta','strings'])
        writer.writeheader()

        for root, dirs, files in os.walk(USB_MOUNT):
            for f in files:
                path = os.path.join(root, f)
                try:
                    if os.path.splitext(f)[1].lower() in SKIP_EXT:
                        continue
                    matches = rules.match(path)
                    if matches:
                        for m in matches:
                            strings = ";".join([ "{}:{}".format(s[0], s[2][:200].replace("\n"," ")) for s in m.strings ])
                            writer.writerow({'filepath': path, 'rule': m.rule, 'meta': m.meta, 'strings': strings})
                        # optional quarantine
                        if QUARANTINE_DIR:
                            dest = os.path.join(QUARANTINE_DIR, os.path.relpath(path, USB_MOUNT))
                            os.makedirs(os.path.dirname(dest), exist_ok=True)
                            shutil.move(path, dest)
                except Exception as e:
                    print("Error scanning", path, e)

    print("Scan complete. Report:", REPORT_CSV)
    if QUARANTINE_DIR:
        print("Quarantined matches to:", QUARANTINE_DIR)

if __name__ == "__main__":
    main()
