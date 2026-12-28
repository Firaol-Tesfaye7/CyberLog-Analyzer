#!/usr/bin/env bash
# Ubuntu / Debian / WSL: install, build, test. Output is saved to test_output.txt.
set -eo pipefail
cd "$(dirname "$0")/.."
sudo apt-get update
sudo apt-get install -y build-essential flex python3-pytest python3-sqlalchemy python3-flask python3-reportlab
make -C scanner test 2>&1 | tee test_output.txt
echo "Start the application with: make run"
