#!/usr/bin/env sh
# Fetch the official Zeek 9.0.2 image (Docker Hub zeek/zeek:9.0.2-amd64) WITHOUT a Docker daemon,
# pinned by manifest digest, verify every layer's SHA-256, and unpack it as a root filesystem.
# Zeek is then run with chroot (lab/run_zeek.sh). Nothing is installed system-wide.
#   sh tools/fetch_zeek.sh [DEST]     default DEST=/home/user/upstream/zeek-9.0.2
# Needs: curl, python3, tar. Network: auth.docker.io, registry-1.docker.io (+ its blob CDN).
set -e
REPO=zeek/zeek
DIGEST=sha256:72ce114e08861889004732ca3f65744eb9b5b6ac69940e9633c58a496eb0f320   # 9.0.2-amd64
DEST="${1:-/home/user/upstream/zeek-9.0.2}"
mkdir -p "$DEST/layers"
TOK=$(curl -fsS "https://auth.docker.io/token?service=registry.docker.io&scope=repository:$REPO:pull" \
      | python3 -c "import json,sys;print(json.load(sys.stdin)['token'])")
H="Authorization: Bearer $TOK"
curl -fsS -H "$H" -H "Accept: application/vnd.docker.distribution.manifest.v2+json" \
     "https://registry-1.docker.io/v2/$REPO/manifests/$DIGEST" -o "$DEST/manifest.json"
GOT="sha256:$(sha256sum "$DEST/manifest.json" | cut -d' ' -f1)"
[ "$GOT" = "$DIGEST" ] || { echo "manifest digest mismatch: $GOT" >&2; exit 1; }
CFG=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['config']['digest'])" "$DEST/manifest.json")
curl -fsSL -H "$H" "https://registry-1.docker.io/v2/$REPO/blobs/$CFG" -o "$DEST/config.json"
[ "sha256:$(sha256sum "$DEST/config.json" | cut -d' ' -f1)" = "$CFG" ] || { echo "config digest mismatch" >&2; exit 1; }
rm -rf "$DEST/rootfs"; mkdir -p "$DEST/rootfs"
for L in $(python3 -c "import json,sys;[print(l['digest']) for l in json.load(open(sys.argv[1]))['layers']]" "$DEST/manifest.json"); do
  F="$DEST/layers/${L#sha256:}.tar.gz"
  [ -f "$F" ] || curl -fsSL -H "$H" "https://registry-1.docker.io/v2/$REPO/blobs/$L" -o "$F"
  [ "sha256:$(sha256sum "$F" | cut -d' ' -f1)" = "$L" ] || { echo "layer digest mismatch: $L" >&2; exit 1; }
  tar -xzf "$F" -C "$DEST/rootfs" --exclude='.wh.*' --no-same-owner
  echo "ok layer $L"
done
chroot "$DEST/rootfs" /usr/local/zeek/bin/zeek --version
sha256sum "$DEST/rootfs/usr/local/zeek/bin/zeek"
