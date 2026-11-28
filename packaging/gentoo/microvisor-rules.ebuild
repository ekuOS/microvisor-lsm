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
}
