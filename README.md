Installation guide

1. Update your system

sudo apt update

2. Install Python 3

sudo apt install python3 -y

3. Go to the folder where the file is saved

cd ~/Downloads

4. Run the tool

python3 nexa.py

Usage

Scan a website using all modules:

python3 nexa.py https://example.com --modules all

Run only the XSS module:

python3 nexa.py https://example.com --modules xss

Save the scan results as JSON:

python3 nexa.py https://example.com --modules all --json report.json

Requirements

Python 3.8 or newer

No additional Python packages required.

Note: Only scan websites that you own or have explicit permission to test.
