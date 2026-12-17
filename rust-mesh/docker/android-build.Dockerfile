# Image de build de l'APK Android rust-mesh (Rust + NDK + SDK + Gradle).
FROM rust:1.100-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        openjdk-17-jdk-headless unzip wget ca-certificates \
    && rm -rf /var/lib/apt/lists/*

ENV JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64
ENV ANDROID_HOME=/opt/android-sdk
ENV ANDROID_SDK_ROOT=/opt/android-sdk
ARG CMDLINE_TOOLS=commandlinetools-linux-15859902_latest.zip
ARG NDK_VERSION=27.2.12479018
ARG GRADLE_VERSION=8.10.2

RUN mkdir -p $ANDROID_HOME/cmdline-tools \
    && wget -q https://dl.google.com/android/repository/${CMDLINE_TOOLS} -O /tmp/cmdline.zip \
    && unzip -q /tmp/cmdline.zip -d $ANDROID_HOME/cmdline-tools \
    && mv $ANDROID_HOME/cmdline-tools/cmdline-tools $ANDROID_HOME/cmdline-tools/latest \
    && rm /tmp/cmdline.zip
ENV PATH=$ANDROID_HOME/cmdline-tools/latest/bin:$PATH

RUN yes | sdkmanager --licenses >/dev/null \
    && sdkmanager "platforms;android-35" "build-tools;35.0.0" "platform-tools" "ndk;${NDK_VERSION}"
ENV ANDROID_NDK_HOME=$ANDROID_HOME/ndk/${NDK_VERSION}

RUN wget -q https://services.gradle.org/distributions/gradle-${GRADLE_VERSION}-bin.zip -O /tmp/gradle.zip \
    && unzip -q /tmp/gradle.zip -d /opt && rm /tmp/gradle.zip
ENV PATH=/opt/gradle-${GRADLE_VERSION}/bin:$PATH

# Cargo/rustup installés dans l'image (/usr/local), lisibles par tout utilisateur.
RUN rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android \
    && cargo install cargo-ndk --locked \
    && chmod -R a+rX /usr/local/cargo /usr/local/rustup \
    && chmod -R a+rwX $ANDROID_HOME
WORKDIR /work
