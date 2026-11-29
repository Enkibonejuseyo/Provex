#!/usr/bin/env bash
# Build the fixed ordinary-UID caller used by the shared device checks.
set -euo pipefail

UNIFIED_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UNIFIED_REPO="$(cd "$UNIFIED_ROOT/../../.." && pwd)"
UNIFIED_WORK="${UNIFIED_WORK:-$UNIFIED_REPO/tmp/unified_probe}"
UNIFIED_BUILD="$UNIFIED_WORK/build"
UNIFIED_JDK="${UNIFIED_JDK:-/usr/lib/jvm/default-java}"
UNIFIED_SDK="${UNIFIED_SDK:-$HOME/Android/Sdk}"
UNIFIED_TOOLS="${UNIFIED_TOOLS:-$UNIFIED_SDK/build-tools/35.0.0}"
UNIFIED_ANDROID_JAR="${UNIFIED_ANDROID_JAR:-$UNIFIED_SDK/platforms/android-35/android.jar}"
UNIFIED_APK="${UNIFIED_APK:-$UNIFIED_REPO/provex/assets/provex-agent.apk}"
UNIFIED_PROVENANCE="${UNIFIED_PROVENANCE:-$UNIFIED_REPO/provex/assets/provex-agent.provenance.json}"
UNIFIED_KEYSTORE="${UNIFIED_KEYSTORE:-$UNIFIED_WORK/unified.keystore}"

UNIFIED_SOURCES=(
    "$UNIFIED_ROOT/src/com/provex/probe/QueryReceiver.java"
    "$UNIFIED_ROOT/src/com/provex/probe/ReadReceiver.java"
    "$UNIFIED_ROOT/src/com/provex/consumerprobe/LaunchActivity.java"
    "$UNIFIED_ROOT/src/com/provex/consumerprobe/ProbeProvider.java"
    "$UNIFIED_ROOT/src/com/provex/grantprobe/GrantActivity.java"
)
for required in "$UNIFIED_JDK/bin/java" "$UNIFIED_JDK/bin/javac" \
                "$UNIFIED_JDK/bin/jar" "$UNIFIED_JDK/bin/keytool" \
                "$UNIFIED_ANDROID_JAR" "$UNIFIED_TOOLS/lib/d8.jar" \
                "$UNIFIED_TOOLS/lib/apksigner.jar" "${UNIFIED_SOURCES[@]}"; do
    if [[ ! -f "$required" ]]; then
        echo "Missing unified probe build input: $required" >&2
        exit 1
    fi
done

mkdir -p "$UNIFIED_WORK"
rm -rf "$UNIFIED_BUILD"
mkdir -p "$UNIFIED_BUILD/classes" "$UNIFIED_BUILD/dex"
"$UNIFIED_JDK/bin/javac" --release 8 -classpath "$UNIFIED_ANDROID_JAR" \
    -d "$UNIFIED_BUILD/classes" "${UNIFIED_SOURCES[@]}"
"$UNIFIED_JDK/bin/jar" cf "$UNIFIED_BUILD/classes.jar" \
    -C "$UNIFIED_BUILD/classes" .
"$UNIFIED_JDK/bin/java" -cp "$UNIFIED_TOOLS/lib/d8.jar" com.android.tools.r8.D8 \
    --min-api 26 --lib "$UNIFIED_ANDROID_JAR" \
    --output "$UNIFIED_BUILD/dex" "$UNIFIED_BUILD/classes.jar"

if [[ -x "$UNIFIED_TOOLS/aapt" && -x "$UNIFIED_TOOLS/zipalign" ]]; then
    "$UNIFIED_TOOLS/aapt" package -f -M "$UNIFIED_ROOT/AndroidManifest.xml" \
        -I "$UNIFIED_ANDROID_JAR" -F "$UNIFIED_BUILD/unsigned.apk"
    UNIFIED_ALIGN=("$UNIFIED_TOOLS/zipalign" -f 4 \
        "$UNIFIED_BUILD/with-dex.apk" "$UNIFIED_BUILD/aligned.apk")
elif [[ -f "$UNIFIED_TOOLS/aapt.exe" && -f "$UNIFIED_TOOLS/zipalign.exe" ]] \
        && command -v wslpath >/dev/null; then
    "$UNIFIED_TOOLS/aapt.exe" package -f \
        -M "$(wslpath -w "$UNIFIED_ROOT/AndroidManifest.xml")" \
        -I "$(wslpath -w "$UNIFIED_ANDROID_JAR")" \
        -F "$(wslpath -w "$UNIFIED_BUILD/unsigned.apk")"
    UNIFIED_ALIGN=("$UNIFIED_TOOLS/zipalign.exe" -f 4 \
        "$(wslpath -w "$UNIFIED_BUILD/with-dex.apk")" \
        "$(wslpath -w "$UNIFIED_BUILD/aligned.apk")")
else
    echo "No runnable aapt/zipalign found in $UNIFIED_TOOLS" >&2
    exit 1
fi

# Normalize ZIP member order and timestamps before signing, so the same source
# and local signing key produce the same APK bytes on repeated builds.
python3 - "$UNIFIED_BUILD/unsigned.apk" "$UNIFIED_BUILD/dex/classes.dex" \
    "$UNIFIED_BUILD/with-dex.apk" <<'PY'
from pathlib import Path
from zipfile import ZIP_STORED, ZipFile, ZipInfo
import sys

unsigned, dex, output = map(Path, sys.argv[1:])
with ZipFile(unsigned) as source, ZipFile(output, 'w') as target:
    entries = {name: source.read(name) for name in source.namelist()}
    entries['classes.dex'] = dex.read_bytes()
    for name in sorted(entries):
        info = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
        info.compress_type = ZIP_STORED
        info.external_attr = 0o644 << 16
        target.writestr(info, entries[name])
PY
"${UNIFIED_ALIGN[@]}"

if [[ ! -f "$UNIFIED_KEYSTORE" ]]; then
    "$UNIFIED_JDK/bin/keytool" -genkeypair -noprompt \
        -keystore "$UNIFIED_KEYSTORE" -storetype PKCS12 \
        -storepass provexunified -keypass provexunified \
        -alias unified -keyalg RSA -keysize 2048 -validity 3650 \
        -dname "CN=Provex Unified Probe, OU=Local Test, O=Provex, C=US"
fi
"$UNIFIED_JDK/bin/java" -cp "$UNIFIED_TOOLS/lib/apksigner.jar" \
    com.android.apksigner.ApkSignerTool sign \
    --ks "$UNIFIED_KEYSTORE" --ks-key-alias unified \
    --ks-pass pass:provexunified --key-pass pass:provexunified \
    --v4-signing-enabled false \
    --out "$UNIFIED_APK" "$UNIFIED_BUILD/aligned.apk"
"$UNIFIED_JDK/bin/java" -cp "$UNIFIED_TOOLS/lib/apksigner.jar" \
    com.android.apksigner.ApkSignerTool verify --verbose --print-certs \
    "$UNIFIED_APK" > "$UNIFIED_WORK/signature.txt"

python3 - "$UNIFIED_REPO" "$UNIFIED_APK" "$UNIFIED_PROVENANCE" \
    "$UNIFIED_WORK/signature.txt" "${UNIFIED_SOURCES[@]}" <<'PY'
import hashlib
import json
from pathlib import Path
import re
import sys

from xml.etree import ElementTree

repo, apk, provenance, signature, *java_sources = map(Path, sys.argv[1:])
manifest_path = repo / 'provex/assets/agent/AndroidManifest.xml'
sources = [manifest_path, repo / 'provex/assets/agent/build.sh', *java_sources]
manifest = ElementTree.parse(manifest_path).getroot()
android_name = '{http://schemas.android.com/apk/res/android}name'
text = signature.read_text()
match = re.search(r'Signer #1 certificate SHA-256 digest:\s*([0-9a-f]{64})', text)
if (match is None
        or 'Verified using v2 scheme (APK Signature Scheme v2): true' not in text
        or 'Verified using v3 scheme (APK Signature Scheme v3): true' not in text):
    raise SystemExit('APK signature verification incomplete')
document = {
    'document_type': 'provex.unified_probe_provenance',
    'schema_version': 1,
    'artifact': apk.name,
    'apk_sha256': hashlib.sha256(apk.read_bytes()).hexdigest(),
    'size_bytes': apk.stat().st_size,
    'package_name': 'org.provex.unifiedprobe',
    'display_name': 'Provex Agent',
    'min_sdk': 26,
    'target_sdk': 29,
    'requested_permissions': [node.attrib[android_name] for node in manifest.findall('uses-permission')],
    'components': [node.attrib[android_name] for node in manifest.find('application')],
    'source_sha256': {
        str(path.relative_to(repo)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sources
    },
    'signer_certificate_sha256': match.group(1),
    'signature_schemes_verified': ['v2', 'v3'],
    'build_key_scope': 'local persistent keystore; repeatable on this machine',
}
provenance.write_text(json.dumps(document, indent=2) + '\n')
PY
echo "$UNIFIED_APK"
