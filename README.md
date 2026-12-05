# ForensiX

A small, read-only digital forensics tool written in Python for the Data Recovery course (UESTC).
Author: Fareed Sidra (202614090110).

## Functions
- Image acquisition with MD5 / SHA-256 verification
- MBR and GPT partition analysis
- FAT32 and NTFS deleted file listing and recovery
- Signature carving (JPEG, PNG, PDF, ZIP) with validation and bifragment gap carving
- USB connection history from an exported Windows event log (XML or CSV)
- Hex preview, audit log and HTML case report

## Requirements
Python 3.8 or newer with Tkinter (included in the python.org Windows installer).
No other packages. Optional: `djpeg` for JPEG validation and JPEG gap carving.

## Run
    python run.py                       # window
    python run.py analyze disk.img      # recover and carve from the command line
    python run.py list disk.img
    python run.py usb events.csv
    python run.py acquire source.bin copy.img

Results are written to `case_output/`. Evidence is opened read-only.

## Tests
    python tests/test_usblog.py
    sudo bash tests/make_images.sh work          # Linux; see script for packages
    python3 tests/run_tests.py work results
    sudo bash tests/limit_tests.sh limits        # cases expected to fail

Use only on devices and data you are allowed to examine.
