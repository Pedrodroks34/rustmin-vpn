Name:           rustmin-vpn
Version:        1.2.0
Release:        1%{?dist}
Summary:        Unofficial native Linux client compatible with Radmin VPN
# The licences of the Rust crates inside the programs are in THIRD_PARTY_LICENSES.txt.
License:        GPL-3.0-only AND MIT
URL:            https://github.com/Pedrodroks34/rustmin-vpn
Source0:        %{name}-%{version}.tar.gz
ExclusiveArch:  x86_64 aarch64

BuildRequires:  cargo >= 1.95
BuildRequires:  gcc
BuildRequires:  pkgconfig(openssl) >= 3.0
BuildRequires:  pkgconfig(fontconfig)
BuildRequires:  python3
BuildRequires:  desktop-file-utils
BuildRequires:  systemd-rpm-macros
%{?systemd_requires}

# The window opens these libraries when it starts, so the build cannot find them.
Requires:       fontconfig
# Without any font the window has no text.
Requires:       font(:lang=en)
Requires:       hicolor-icon-theme
Requires:       libglvnd-egl%{?_isa}
Requires:       libglvnd-glx%{?_isa}
Requires:       libwayland-client%{?_isa}
Requires:       libwayland-egl%{?_isa}
Requires:       libX11%{?_isa}
Requires:       libX11-xcb%{?_isa}
Requires:       libxcb%{?_isa}
Requires:       libXcursor%{?_isa}
Requires:       libXi%{?_isa}
Requires:       libXrender%{?_isa}
Requires:       libxkbcommon%{?_isa}
Requires:       libxkbcommon-x11%{?_isa}
Recommends:     libnotify

# The programs are already stripped, so there is nothing for a debug package.
%global debug_package %{nil}

%description
Rustmin VPN joins networks of Radmin VPN from Linux. The package has a
background service that runs without root, a graphical interface and a
command line.

This is an independent project. It is not made, endorsed or supported by
Famatech.

%prep
%autosetup

%build
export CARGO_TARGET_DIR="%{_builddir}/rustmin-target"
packaging/compile.sh fetch
packaging/compile.sh build

%install
packaging/install-files.sh "%{_builddir}/rustmin-target/release" "%{buildroot}" "%{_prefix}"

%check
desktop-file-validate %{buildroot}%{_datadir}/applications/%{name}.desktop

%post
%systemd_post %{name}.service
if [ -e /usr/local/share/rustmin-vpn/manifest ]; then
  echo "WARNING: an installation in /usr/local hides this package. Remove it: sudo /usr/local/share/rustmin-vpn/uninstall.sh"
fi

%preun
%systemd_preun %{name}.service

%postun
%systemd_postun_with_restart %{name}.service

%files
%{_bindir}/rustmin
%{_bindir}/rustmin-gui
%{_unitdir}/%{name}.service
%{_sysusersdir}/%{name}.conf
%{_datadir}/applications/%{name}.desktop
%{_datadir}/icons/hicolor/*/apps/%{name}.*
%license %{_datadir}/licenses/%{name}
%doc %{_datadir}/doc/%{name}

%changelog
* Thu Dec 31 2026 Rustmin VPN project <packages@rustmin-vpn.invalid> - 1.2.0-1
- The changes are in CHANGELOG.md.

* Wed Dec 30 2026 Rustmin VPN project <packages@rustmin-vpn.invalid> - 1.1.0-1
- The changes are in CHANGELOG.md.

* Sat Dec 26 2026 Rustmin VPN project <packages@rustmin-vpn.invalid> - 1.0.1-1
- The changes are in CHANGELOG.md.

* Thu Dec 24 2026 Rustmin VPN project <packages@rustmin-vpn.invalid> - 1.0.0-1
- The changes are in CHANGELOG.md.
