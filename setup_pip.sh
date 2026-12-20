#!/bin/bash

# Go to the directory containing this script
cd "$(dirname "$0")"

# Create virtual environment only if it does not exist
if [ ! -f "myvenv/bin/python" ]; then
    echo "[+] Creating virtual environment..."
    python3 -m venv myvenv
else
    echo "[+] Existing virtual environment found. Reusing myvenv."
fi

# Activate virtual environment
source myvenv/bin/activate

# Install system dependencies
sudo apt install bettercap -y
sudo apt install ettercap-text-only -y

# Install/update package
python -m pip install --upgrade stealth-chopper

# Define commands
alias stealth-chopper="sudo $(pwd)/myvenv/bin/stealth-chopper"

alias stealth-chopper-webcap='streamlit run "$(myvenv/bin/python -c "import stealth_chopper, pathlib; print(pathlib.Path(stealth_chopper.__file__).parent / '\''pcap_web.py'\'')")"'

clear

# Run StealthChopper
stealth-chopper

stealth-chopper-pcap -h
stealth-chopper-pcap

stealth-chopper-webcap
