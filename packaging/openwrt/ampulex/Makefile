# OpenWrt packages: "ampulex" with the minimal build (DNS, lists, API and command
# line) and "ampulex-panel" with the control panel for it.
# Copy this directory into package/ of an OpenWrt buildroot or SDK.

include $(TOPDIR)/rules.mk

PKG_NAME:=ampulex
PKG_VERSION:=0.1.0
PKG_RELEASE:=1

PKG_SOURCE_PROTO:=git
PKG_SOURCE_URL:=https://github.com/ampulex-dev/ampulex.git
PKG_SOURCE_VERSION:=v$(PKG_VERSION)
# Known only once the tag exists. For a feed, `make package/ampulex/download`
# and then `make package/ampulex/check FIXUP=1` put the hash here.
PKG_MIRROR_HASH:=skip

PKG_LICENSE:=GPL-3.0-only
PKG_LICENSE_FILES:=LICENSE

PKG_BUILD_DEPENDS:=rust/host
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/rust/rust-package.mk

# Without this, aws-lc gathers extra randomness from CPU timing, which takes most
# of the CPU time at startup. See "Randomness" in docs/decisions.md.
CARGO_PKG_VARS+=AWS_LC_SYS_NO_JITTER_ENTROPY=1

define Package/ampulex
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=IP Addresses and Names
  TITLE:=Network-wide DNS filter (minimal build)
  URL:=https://github.com/ampulex-dev/ampulex
  # Ampulex counts with 64-bit atomics, which these processors do not have.
  DEPENDS:=$(RUST_ARCH_DEPENDS) @(!mips&&!mipsel&&!powerpc) @(!arm||arm_v6||arm_v6k||arm_v7)
  USERID:=ampulex=953:ampulex=953
endef

define Package/ampulex/description
  DNS filter with encrypted upstreams, block lists and per-device policies.
  This build leaves out the proxy and the embedded control panel.
endef

define Package/ampulex-panel
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=IP Addresses and Names
  TITLE:=Control panel for Ampulex
  URL:=https://github.com/ampulex-dev/ampulex
  DEPENDS:=+ampulex
  PKGARCH:=all
endef

define Package/ampulex-panel/description
  The control panel in the browser, which the minimal build of Ampulex serves
  once it is installed. Takes about 45 KB.
endef

# Building the panel needs Bun, which OpenWrt does not have, so it comes from the
# release. It only has files for the browser.
PANEL_FILE:=ampulex-panel-$(PKG_VERSION).tar.gz
ifneq ($(CONFIG_PACKAGE_ampulex-panel),)
  define Download/panel
    URL:=https://github.com/ampulex-dev/ampulex/releases/download/v$(PKG_VERSION)
    FILE:=$(PANEL_FILE)
    # Known only once the release exists: the line of this file in its SHA256SUMS.
    HASH:=skip
  endef
  $(eval $(call Download,panel))
endif

define Package/ampulex/conffiles
/etc/ampulex/ampulex.toml
endef

define Build/Compile
	$(call Build/Compile/Cargo,crates/ampulexd,--no-default-features)
	$(call Build/Compile/Cargo,crates/ampulex-cli)
endef

define Package/ampulex/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/usr/lib/ampulex $(1)/etc/init.d $(1)/etc/ampulex $(1)/lib/upgrade/keep.d
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/ampulexd $(1)/usr/bin/
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/ampulex $(1)/usr/bin/
	$(INSTALL_BIN) ./files/pair-dhcp $(1)/usr/lib/ampulex/pair-dhcp
	$(INSTALL_BIN) ./files/ampulexd.init $(1)/etc/init.d/ampulexd
	$(INSTALL_CONF) ./files/ampulex.toml $(1)/etc/ampulex/ampulex.toml
	$(INSTALL_DATA) ./files/ampulex.keep $(1)/lib/upgrade/keep.d/ampulex
endef

# Without the package, nobody would take the paired instance out of DHCP.
define Package/ampulex/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || [ "$${PKG_UPGRADE}" = 1 ] || /usr/lib/ampulex/pair-dhcp undo
exit 0
endef

define Package/ampulex-panel/install
	$(INSTALL_DIR) $(1)/usr/share/ampulex/panel
	# The text of the GPL would be a third of the package. OpenWrt has it.
	$(TAR) -C $(1)/usr/share/ampulex/panel --exclude=./LICENSE -xzf $(DL_DIR)/$(PANEL_FILE)
endef

$(eval $(call BuildPackage,ampulex))
$(eval $(call BuildPackage,ampulex-panel))
