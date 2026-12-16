#!/usr/bin/env bash
# Builds encodeperm.jar without Gradle, using only a JDK.
# Downloads the Montoya API (compile-only) if it is not already present.
set -euo pipefail

MONTOYA_VERSION="2026.7"
MONTOYA_JAR="libs/montoya-api-${MONTOYA_VERSION}.jar"
MONTOYA_URL="https://repo1.maven.org/maven2/net/portswigger/burp/extensions/montoya-api/${MONTOYA_VERSION}/montoya-api-${MONTOYA_VERSION}.jar"

cd "$(dirname "$0")"
mkdir -p libs build/classes build/libs

if [ ! -f "$MONTOYA_JAR" ]; then
    echo "[*] Downloading Montoya API ${MONTOYA_VERSION}..."
    curl -fsSL -o "$MONTOYA_JAR" "$MONTOYA_URL"
fi

echo "[*] Compiling..."
find src/main/java -name '*.java' > build/sources.txt
javac -d build/classes -cp "$MONTOYA_JAR" @build/sources.txt

echo "[*] Packaging..."
jar --create --file build/libs/encodeperm.jar -C build/classes .

echo "[+] Built build/libs/encodeperm.jar"
