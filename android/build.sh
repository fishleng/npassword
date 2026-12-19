#!/bin/bash
# Npassword Android 重建版編譯（唔用 Gradle，JDK17 + build-tools 34）
set -euo pipefail
cd "$(dirname "$0")"
export JAVA_HOME="$HOME/workspace/tools/jdk"
export PATH="$JAVA_HOME/bin:$PATH"
BT="$HOME/workspace/tools/android-sdk/build-tools/34.0.0"
AJAR="$HOME/workspace/tools/android-sdk/platforms/android-34/android.jar"

rm -rf build
mkdir -p build/classes build/dex build/assets/www dist

# assets 入面放 www/index.html 原檔（唔改內容，bridge 執行時注入）
cp ../www/index.html build/assets/www/index.html

javac -encoding UTF-8 -source 8 -target 8 -cp "$AJAR" -d build/classes \
  $(find app/src/main/java -name '*.java')

"$BT/aapt2" compile --dir app/src/main/res -o build/res.zip
"$BT/aapt2" link \
  --manifest app/src/main/AndroidManifest.xml \
  -I "$AJAR" \
  -A build/assets \
  --min-sdk-version 29 \
  --target-sdk-version 34 \
  --version-code 32 \
  --version-name 1.7.5 \
  -o build/unsigned.apk \
  build/res.zip

"$BT/d8" --lib "$AJAR" --min-api 29 --output build/dex \
  $(find build/classes -name '*.class')
(cd build/dex && zip -q ../unsigned.apk classes.dex)
"$BT/zipalign" -f -p 4 build/unsigned.apk build/aligned.apk

if [ ! -f debug.keystore ]; then
  keytool -genkeypair -keystore debug.keystore -alias androiddebugkey \
    -storepass android -keypass android -keyalg RSA -keysize 2048 \
    -validity 10000 -dname "CN=Android Debug,O=939499,C=MO" >/dev/null 2>&1
fi
"$BT/apksigner" sign --ks debug.keystore --ks-pass pass:android \
  --key-pass pass:android --out dist/Npassword-test.apk build/aligned.apk
echo "BUILD_OK dist/Npassword-test.apk"
