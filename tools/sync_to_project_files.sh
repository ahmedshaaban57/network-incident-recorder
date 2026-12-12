#!/usr/bin/env sh
# Copy the working tree (with .git) onto the shared project folder. Overlay only: nothing there is deleted.
set -e
cd "$(dirname "$0")/.."
DEST=/mnt/project-files/network-incident-recorder
mkdir -p "$DEST"
tar --exclude=./tools/rea/node_modules --exclude='*.db' --exclude=__pycache__ --exclude=./lab/out --exclude=./build -cf - . | tar -xf - -C "$DEST"
echo "synced to $DEST"
