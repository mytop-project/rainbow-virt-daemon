Name:           rainbow-virtd
Version:        0.3
Release:        %{?build_release}%{!?build_release:1}.unstable%{?dist}
Summary:        Onii Rainbow virtualization daemon (containers and virtual machines)
License:        GPL-3.0-only
URL:            https://github.com/mytop-project/rainbow-virt-daemon
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cmake
BuildRequires:  gcc
BuildRequires:  python3
BuildRequires:  systemd-rpm-macros
BuildRequires:  pkgconfig(libvirt) >= 8.0
BuildRequires:  pkgconfig(libcrypto) >= 3.0
BuildRequires:  pkgconfig(json-c) >= 0.15
BuildRequires:  pkgconfig(libxml-2.0) >= 2.9
# libvirt XML is read by a small Rust library (tracker #1037, D-MAP3), built offline from Fedora's crate registry.
BuildRequires:  cargo-rpm-macros
BuildRequires:  (crate(roxmltree/default) >= 0.19 with crate(roxmltree/default) < 0.22)
Requires:       podman
Requires:       systemd
Suggests:       %{name}-vm
# The native daemon (tracker #1037, J4e) replaces the Kotlin daemon of 0.2 under the same names: no JVM.
# Renamed from mytop-container-agent (2026-12). The old command, user unit and socket path stay as links for one release.
Provides:       mytop-container-agent = %{version}-%{release}
Obsoletes:      mytop-container-agent < 0.2

%description
Onii Rainbow's virtualization daemon and its command-line client: rootless Podman containers, integrated containers,
Distrobox and, with rainbow-virtd-vm, libvirt QEMU virtual machines. A native program that talks to libvirt through its
C API. The identity helper, a small system service, tells each user's daemon which program is calling it.

%package vm
Summary:        libvirt QEMU virtual machines for rainbow-virtd, and the VM viewer
Provides:       mytop-container-agent-vm = %{version}-%{release}
Obsoletes:      mytop-container-agent-vm < 0.2
Requires:       %{name}%{?_isa} = %{version}-%{release}
Requires:       (libvirt-daemon-kvm or libvirt-daemon-qemu)
# Disk images for new VMs.
Requires:       qemu-img
# The private viewer (mytop-view-compartment) is a GTK 3 program written against GObject Introspection that opens the
# VM's display through libvirt's Python bindings; SPICE is the default display and carries the opt-in microphone.
Requires:       python3
Requires:       python3-libvirt
Requires:       gtk3
Requires:       python3-gobject
Requires:       spice-gtk3
# Shared folders and the home share are virtiofs; a VM that asks for a share without it is refused.
Requires:       virtiofsd
# VNC displays are the alternative a person must pick; viewing them needs gtk-vnc2.
Recommends:     gtk-vnc2
# A generated cloud-init seed is written with the first of these that is installed.
Recommends:     xorriso

%description vm
What rainbow-virtd needs for virtual machines in the user's libvirt session: QEMU, qemu-img, virtiofsd, and the private
VM viewer.

%prep
%autosetup
# Cargo finds this configuration from the build directory below the sources.
%cargo_prep

%build
%cmake -DCMAKE_BUILD_TYPE=Release -DRVD_WERROR=OFF -DCMAKE_SKIP_BUILD_RPATH=ON
%cmake_build --target rainbow-virt-daemon rainbow-virtd-client rainbow-virtd-identity

%install
install -d %{buildroot}%{_libexecdir}/%{name} %{buildroot}%{_bindir}
install -m 755 %{__cmake_builddir}/rainbow-virt-daemon %{buildroot}%{_libexecdir}/%{name}/rainbow-virt-daemon
install -m 755 %{__cmake_builddir}/rainbow-virtd-identity %{buildroot}%{_libexecdir}/%{name}/rainbow-virtd-identity
install -m 755 %{__cmake_builddir}/rainbow-virtd-client %{buildroot}%{_bindir}/%{name}
install -Dm 755 %{__cmake_builddir}/rust/release/librvd_libvirt_xml.so %{buildroot}%{_libdir}/librvd_libvirt_xml.so.0
# Pre-rename compatibility, one release.
ln -s %{name} %{buildroot}%{_bindir}/mytop-container-agent
install -Dm 644 packaging/trust.conf %{buildroot}%{_datadir}/rainbow-virt-daemon/trust.conf
install -Dm 644 packaging/systemd/%{name}.service %{buildroot}%{_userunitdir}/%{name}.service
# A user's old `systemctl --user enable` link points at the old unit name; as an alias it starts the new unit.
ln -s %{name}.service %{buildroot}%{_userunitdir}/mytop-container-agent.service
install -Dm 644 packaging/systemd/rainbow-virtd-identity.socket %{buildroot}%{_unitdir}/rainbow-virtd-identity.socket
install -Dm 644 packaging/systemd/rainbow-virtd-identity.service %{buildroot}%{_unitdir}/rainbow-virtd-identity.service
install -d %{buildroot}%{_presetdir}
echo 'enable rainbow-virtd-identity.socket' > %{buildroot}%{_presetdir}/80-rainbow-virtd.preset

install -m 755 viewer/check-running-compartments.py %{buildroot}%{_bindir}/mytop-check-running-compartments
install -d %{buildroot}%{_libexecdir}/%{name}/viewer
install -m 755 viewer/view-compartment.py %{buildroot}%{_libexecdir}/%{name}/viewer/view-compartment.py
install -m 644 viewer/view-compartment-graphics.py %{buildroot}%{_libexecdir}/%{name}/viewer/view-compartment-graphics.py
ln -s ../libexec/%{name}/viewer/view-compartment.py %{buildroot}%{_bindir}/mytop-view-compartment

%check
test -x %{buildroot}%{_bindir}/%{name}
test -x %{buildroot}%{_libexecdir}/%{name}/rainbow-virt-daemon
test -x %{buildroot}%{_libexecdir}/%{name}/rainbow-virtd-identity
grep -Fx 'ExecStart=%{_libexecdir}/%{name}/rainbow-virt-daemon --listen %%t/rainbow-virtd/agent.sock' \
    %{buildroot}%{_userunitdir}/%{name}.service
grep -Fx 'RuntimeDirectory=rainbow-virtd mytop-container-agent' %{buildroot}%{_userunitdir}/%{name}.service
grep -Fx 'ExecStart=%{_libexecdir}/%{name}/rainbow-virtd-identity --socket-activated --idle-exit 60' \
    %{buildroot}%{_unitdir}/rainbow-virtd-identity.service
! LD_LIBRARY_PATH=%{buildroot}%{_libdir} %{buildroot}%{_bindir}/%{name} 2> usage.txt
grep -q 'Usage: rainbow-virtd-client' usage.txt

%post
%systemd_user_post %{name}.service
%systemd_post rainbow-virtd-identity.socket
# The identity helper is needed as soon as the daemon runs, not from the next boot.
if [ -d /run/systemd/system ]; then
    systemctl start rainbow-virtd-identity.socket >/dev/null 2>&1 || :
fi
# On upgrade from the Kotlin daemon the old package's %%postun runs, not ours: mark the unit so running daemons restart at
# the end of the transaction instead of keeping the old program.
if [ "$1" -gt 1 ] && [ -x "%{_systemd_util_dir}/systemd-update-helper" ]; then
    %{_systemd_util_dir}/systemd-update-helper mark-restart-user-units %{name}.service || :
fi

%preun
%systemd_user_preun %{name}.service
%systemd_preun rainbow-virtd-identity.socket rainbow-virtd-identity.service

%triggerpostun -- mytop-container-agent < 0.2
if [ -x "%{_systemd_util_dir}/systemd-update-helper" ]; then
    %{_systemd_util_dir}/systemd-update-helper mark-restart-user-units %{name}.service || :
fi

%postun
%systemd_user_postun_with_restart %{name}.service
%systemd_postun_with_restart rainbow-virtd-identity.service

%files
%license LICENSE
%{_bindir}/%{name}
%{_bindir}/mytop-container-agent
%dir %{_libexecdir}/%{name}
%{_libexecdir}/%{name}/rainbow-virt-daemon
%{_libexecdir}/%{name}/rainbow-virtd-identity
%{_libdir}/librvd_libvirt_xml.so.0
%dir %{_datadir}/rainbow-virt-daemon
%{_datadir}/rainbow-virt-daemon/trust.conf
%{_userunitdir}/%{name}.service
%{_userunitdir}/mytop-container-agent.service
%{_unitdir}/rainbow-virtd-identity.socket
%{_unitdir}/rainbow-virtd-identity.service
%{_presetdir}/80-rainbow-virtd.preset

%files vm
%{_bindir}/mytop-check-running-compartments
%{_bindir}/mytop-view-compartment
%{_libexecdir}/%{name}/viewer/
