# SPDX-License-Identifier: Apache-2.0
#
# Copyright (C) 2026 Cyrille Mortier
# OpenWrt package Makefile for MVM (Mortier VPN Mesh / rust-mesh)

include $(TOPDIR)/rules.mk

PKG_NAME:=mvm
PKG_VERSION:=0.16.7
PKG_RELEASE:=1

PKG_SOURCE_PROTO:=git
PKG_SOURCE_URL:=https://github.com/cyrillemortier/mvm.git
PKG_SOURCE_VERSION:=v$(PKG_VERSION)
PKG_MIRROR_HASH:=skip

PKG_MAINTAINER:=Cyrille Mortier <https://github.com/cyrillemortier/mvm>
PKG_LICENSE:=Apache-2.0
PKG_LICENSE_FILES:=LICENSE-APACHE

PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk

ifneq ($(wildcard $(TOPDIR)/feeds/packages/lang/rust/rust-package.mk),)
  include $(TOPDIR)/feeds/packages/lang/rust/rust-package.mk
endif

ifeq ($(RUSTC_TARGET_ARCH),)
  ifeq ($(ARCH),aarch64)
    RUSTC_TARGET_ARCH:=aarch64-unknown-linux-musl
  else ifeq ($(ARCH),x86_64)
    RUSTC_TARGET_ARCH:=x86_64-unknown-linux-musl
  else ifeq ($(ARCH),arm)
    RUSTC_TARGET_ARCH:=armv7-unknown-linux-musleabihf
  else ifeq ($(ARCH),mipsel)
    RUSTC_TARGET_ARCH:=mipsel-unknown-linux-musl
  else ifeq ($(ARCH),riscv64)
    RUSTC_TARGET_ARCH:=riscv64gc-unknown-linux-musl
  else
    RUSTC_TARGET_ARCH:=$(ARCH)-unknown-linux-musl
  endif
endif

define Package/mvm
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=VPN
  TITLE:=MVM Zero-Trust P2P WireGuard VPN Mesh daemon
  URL:=https://vpn.mortier.live
  DEPENDS:=+kmod-tun +ca-bundle +ip-full
  USERID:=rust-mesh=373:rust-mesh=373
endef

define Package/mvm/description
  MVM (Mortier VPN Mesh / rust-mesh) is a lightweight Zero-Trust P2P VPN mesh
  daemon in user space with post-quantum hybrid WireGuard handshakes, signed
  certificates, automatic NAT traversal, and local Unix socket IPC control.
endef

define Package/mvm/config
  config MVM_PREBUILT_BINARY
    string "Optional path to a pre-compiled static musl mesh binary"
    depends on PACKAGE_mvm
    default ""
    help
      Leave empty to cross-compile mesh-agent from Rust sources with Cargo.
      Set an absolute path to a pre-built static musl binary (/path/to/mesh)
      to package without building the full Rust toolchain inside the SDK.
endef

define Package/mvm/conffiles
/etc/config/mvm
/etc/mvm/
endef

ifneq ($(strip $(CONFIG_MVM_PREBUILT_BINARY)),)
define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Configure
endef

define Build/Compile
	$(CP) $(CONFIG_MVM_PREBUILT_BINARY) $(PKG_BUILD_DIR)/mesh
endef
else
define Build/Compile
	CARGO_HOME="$(DL_DIR)/cargo" \
	CARGO_TARGET_$(shell echo $(RUSTC_TARGET_ARCH) | tr 'a-z-' 'A-Z_')_LINKER="$(TARGET_CC_NOCACHE)" \
	TARGET_CC="$(TARGET_CC_NOCACHE)" \
	RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=yes" \
	cargo build \
		--release \
		--manifest-path "$(PKG_BUILD_DIR)/rust-mesh/Cargo.toml" \
		--target "$(RUSTC_TARGET_ARCH)" \
		-p mesh-agent
	$(CP) "$(PKG_BUILD_DIR)/rust-mesh/target/$(RUSTC_TARGET_ARCH)/release/mesh" "$(PKG_BUILD_DIR)/mesh"
endef
endif

define Package/mvm/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/mesh $(1)/usr/bin/mesh

	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/mvm.config $(1)/etc/config/mvm

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/mvm.init $(1)/etc/init.d/mvm

	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_DATA) ./files/95-mvm.hotplug $(1)/etc/hotplug.d/iface/95-mvm

	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./files/99-mvm-fw4.uci-defaults $(1)/etc/uci-defaults/99-mvm-fw4

	$(INSTALL_DIR) $(1)/etc/mvm
endef

$(eval $(call BuildPackage,mvm))
