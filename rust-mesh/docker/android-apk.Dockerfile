# APK Android construit entièrement dans `docker build` (CI : le démon Docker est celui du runner,
# un `docker run -v $PWD` depuis un job ne verrait pas les sources). Contexte : racine de rust-mesh.
#   docker build -t rust-mesh-android-build -f docker/android-build.Dockerfile docker
#   docker build --build-arg BUILDER=rust-mesh-android-build -f docker/android-apk.Dockerfile -t rust-mesh-apk .
#   docker create --name apk rust-mesh-apk && docker cp apk:/work/android/app/build/outputs/apk/debug/app-debug.apk .
ARG BUILDER=rust-mesh-android-build
ARG APK_BUILD_TYPE=release
FROM ${BUILDER}
ARG APK_BUILD_TYPE=release
ENV APK_BUILD_TYPE=${APK_BUILD_TYPE}
WORKDIR /work
COPY . /work
RUN bash scripts/android-inner-build.sh
