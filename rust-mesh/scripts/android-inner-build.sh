#!/usr/bin/env bash
# Build de l'APK, exécuté DANS l'image docker/android-build.Dockerfile (racine rust-mesh comme cwd).
# Appelé par scripts/build-android.sh (poste local, montage) et docker/android-apk.Dockerfile (CI).
set -euo pipefail
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 \
    -o android/app/src/main/jniLibs build --release -p mesh-android
# Seule libmesh_android.so est chargée ; cargo-ndk copie aussi les cdylib des dépendances.
find android/app/src/main/jniLibs -name "*.so" ! -name "libmesh_android.so" -delete
BUILD_TYPE="${APK_BUILD_TYPE:-release}"
if [ "$BUILD_TYPE" = "debug" ]; then
  cd android && gradle --no-daemon assembleDebug
else
  cd android && gradle --no-daemon assembleRelease
fi
