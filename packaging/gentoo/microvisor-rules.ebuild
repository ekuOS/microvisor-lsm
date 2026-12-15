EAPI=8

DESCRIPTION="Configure browser profile labels for Microvisor"
HOMEPAGE="https://github.com/ekuOS/microvisor-lsm"
SRC_URI="https://ekuos.github.io/microvisor-lsm/gentoo/distfiles/${P}-linux-x86_64.tar.gz"
S="${WORKDIR}"

LICENSE=""
SLOT="0"
KEYWORDS="~amd64"
RDEPEND="sys-apps/attr sys-apps/findutils"
RESTRICT="strip"

src_install() {
	dobin microvisor-rules

	insinto /usr/share/microvisor-rules
	newins - bashrc <<'EOF'
# Reapply Microvisor rules after every package is installed or upgraded.
post_pkg_postinst() {
	local root="${EROOT%/}"
	if [[ -r "${root}/etc/microvisor.yml" && -x "${root}/usr/bin/microvisor-rules" ]]; then
		"${root}/usr/bin/microvisor-rules" restore-exec || true
	fi
}
EOF

	insinto /etc/portage
	newins - bashrc <<'EOF'
# Installed by app-admin/microvisor-rules.
source /usr/share/microvisor-rules/bashrc
EOF
}

pkg_postinst() {
	if ! grep -qs '^source /usr/share/microvisor-rules/bashrc$' "${EROOT}/etc/portage/bashrc"; then
		ewarn "Add 'source /usr/share/microvisor-rules/bashrc' to ${EROOT%/}/etc/portage/bashrc so Microvisor rules are reapplied after package updates."
	fi
}
