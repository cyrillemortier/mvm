# SPDX-License-Identifier: Apache-2.0
#
# Copyright (C) 2026 Cyrille Mortier
# OpenWrt LuCI application (pure client-side JS, OpenWrt 23.05 / 24.10+)

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-mvm
PKG_VERSION:=0.16.7
PKG_RELEASE:=1
PKG_LICENSE:=Apache-2.0
PKG_MAINTAINER:=Cyrille Mortier <https://github.com/cyrillemortier/mvm>

LUCI_TITLE:=LuCI support for MVM (Mortier VPN Mesh)
LUCI_DESCRIPTION:=Client-side JavaScript LuCI view and least-privilege rpcd status bridge for MVM.
LUCI_DEPENDS:=+luci-base +rpcd +mvm
LUCI_PKGARCH:=all

ifneq ($(wildcard $(TOPDIR)/feeds/luci/luci.mk),)
include $(TOPDIR)/feeds/luci/luci.mk
else
include $(INCLUDE_DIR)/package.mk

define Package/luci-app-mvm
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=$(LUCI_TITLE)
  URL:=https://vpn.mortier.live
  DEPENDS:=$(LUCI_DEPENDS)
  PKGARCH:=all
endef

define Package/luci-app-mvm/description
  $(LUCI_DESCRIPTION)
endef

define Build/Compile
endef

define Package/luci-app-mvm/install
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/mvm
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/mvm/config.js \
		$(1)/www/luci-static/resources/view/mvm/config.js

	$(INSTALL_DIR) $(1)/www/luci-static/resources/mvm
	$(INSTALL_DATA) ./htdocs/luci-static/resources/mvm/icon.svg \
		$(1)/www/luci-static/resources/mvm/icon.svg

	$(INSTALL_DIR) $(1)/usr/libexec/rpcd
	$(INSTALL_BIN) ./root/usr/libexec/rpcd/luci.mvm \
		$(1)/usr/libexec/rpcd/luci.mvm

	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./root/usr/share/rpcd/acl.d/luci-app-mvm.json \
		$(1)/usr/share/rpcd/acl.d/luci-app-mvm.json

	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./root/usr/share/luci/menu.d/luci-app-mvm.json \
		$(1)/usr/share/luci/menu.d/luci-app-mvm.json
endef

$(eval $(call BuildPackage,luci-app-mvm))
endif
