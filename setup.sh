#!/bin/bash

if [ ! -d "myvenv" ]; then
    python3 -m venv myvenv
else
    echo "Virtual environment 'myvenv' already exists, skipping creation."
fi

source myvenv/bin/activate

if [ -f "requirements.txt" ]; then
    pip install -r requirements.txt
fi


sudo apt install bettercap -y

chmod +x src/listenOnSomeOne.py

rm -rf src/__pycache__


PROCESSES=("bettercap" "ettercap" "wireshark" "etterfilter" "tshark")

echo "[*] Checking and terminating sniffing tools if running..."

for PROC in "${PROCESSES[@]}"; do
    if pgrep -x "$PROC" >/dev/null; then
        echo "[-] Killing running process: $PROC"
        sudo killall -9 "$PROC"
    else
        echo "[+] $PROC is not running."
    fi
done

x="$PWD"

ALIAS_CMDS=(
    "alias stealth-chopper='sudo $x/myvenv/bin/python $x/src/listenOnSomeOne.py'"
    "alias stealth-chopper-pcap='$x/myvenv/bin/python $x/src/process_pcap.py'"
    "alias stealth-chopper-webcap='streamlit run $x/src/pcap_web.py'"
)

if [[ "${SHELL:-}" == *"zsh"* ]]; then
    RC_FILE="$HOME/.zshrc"
else
    RC_FILE="$HOME/.bashrc"
fi

touch "$RC_FILE"

for ALIAS_CMD in "${ALIAS_CMDS[@]}"; do
    if ! grep -qF "$ALIAS_CMD" "$RC_FILE" 2>/dev/null; then
        printf '%s\n' "$ALIAS_CMD" >> "$RC_FILE"
        echo "[+] Added: $ALIAS_CMD"
    else
        echo "[+] Already exists, skipping: $ALIAS_CMD"
    fi

    # Load alias immediately
    if [[ -n "${ZSH_VERSION:-}" || -n "${BASH_VERSION:-}" ]]; then
        eval "$ALIAS_CMD"
    fi
done

echo "[+] All aliases are now available."

clear

stealth-chopper --interactive

echo "[*] Processing PCAP..."
stealth-chopper-pcap

echo "[*] Launching Streamlit dashboard..."
stealth-chopper-webcap
