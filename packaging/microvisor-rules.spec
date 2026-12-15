%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none

Name: microvisor-rules
Version: %{package_version}
Release: 1
Summary: Configure browser profile labels for Microvisor
License: Unspecified
URL: https://github.com/ekuOS/microvisor-lsm
Source0: microvisor-rules
BuildArch: x86_64
AutoReq: no
Requires: attr, findutils

%description
Apply Microvisor labels from /etc/microvisor.yml or print the commands to apply them.

%install
install -Dm755 "%{SOURCE0}" "%{buildroot}%{_bindir}/microvisor-rules"

%files
%{_bindir}/microvisor-rules

%transfiletriggerin -- /
if [ -r /etc/microvisor.yml ] && [ -x /usr/bin/microvisor-rules ]; then
    /usr/bin/microvisor-rules restore-exec || :
fi
