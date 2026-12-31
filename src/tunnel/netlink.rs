use std::net::Ipv4Addr;
use thiserror::Error;
use tracing::{debug, info};

#[derive(Debug, Error)]
pub enum NetlinkError {
    #[error("no permission (CAP_NET_ADMIN or root is needed): {0}")]
    PermissionDenied(String),
    #[error("network interface '{0}' not found")]
    InterfaceNotFound(String),
    #[error("the interface could not be configured: {0}")]
    IoctlFailed(String),
    #[error("I/O error while configuring the network: {0}")]
    Io(#[from] std::io::Error),
}

pub struct InterfaceConfigurator;

impl InterfaceConfigurator {
    pub fn set_ip_and_netmask(
        ifname: &str,
        ip: Ipv4Addr,
        netmask: Ipv4Addr,
    ) -> std::result::Result<(), NetlinkError> {
        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if sock < 0 {
            return Err(NetlinkError::Io(std::io::Error::last_os_error()));
        }

        struct SockCloser(libc::c_int);
        impl Drop for SockCloser {
            fn drop(&mut self) {
                unsafe { libc::close(self.0) };
            }
        }
        let _guard = SockCloser(sock);

        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        Self::copy_ifname(ifname, &mut ifr.ifr_name)?;

        let sockaddr_in = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(ip.octets()),
            },
            sin_zero: [0; 8],
        };
        unsafe {
            std::ptr::copy_nonoverlapping(
                &sockaddr_in as *const _ as *const u8,
                &mut ifr.ifr_ifru.ifru_addr as *mut _ as *mut u8,
                std::mem::size_of::<libc::sockaddr_in>(),
            );
        }

        let res = unsafe { libc::ioctl(sock, libc::SIOCSIFADDR as _, &ifr) };
        if res < 0 {
            let last_err = std::io::Error::last_os_error();
            if last_err.raw_os_error() == Some(libc::EPERM)
                || last_err.raw_os_error() == Some(libc::EACCES)
            {
                return Err(NetlinkError::PermissionDenied(last_err.to_string()));
            }
            if last_err.raw_os_error() == Some(libc::ENODEV) {
                return Err(NetlinkError::InterfaceNotFound(ifname.to_string()));
            }
            return Err(NetlinkError::IoctlFailed(format!(
                "SIOCSIFADDR failed: {}",
                last_err
            )));
        }

        let mut ifr_mask: libc::ifreq = unsafe { std::mem::zeroed() };
        Self::copy_ifname(ifname, &mut ifr_mask.ifr_name)?;

        let sockaddr_mask = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(netmask.octets()),
            },
            sin_zero: [0; 8],
        };
        unsafe {
            std::ptr::copy_nonoverlapping(
                &sockaddr_mask as *const _ as *const u8,
                &mut ifr_mask.ifr_ifru.ifru_netmask as *mut _ as *mut u8,
                std::mem::size_of::<libc::sockaddr_in>(),
            );
        }

        let res_mask = unsafe { libc::ioctl(sock, libc::SIOCSIFNETMASK as _, &ifr_mask) };
        if res_mask < 0 {
            let last_err = std::io::Error::last_os_error();
            return Err(NetlinkError::IoctlFailed(format!(
                "SIOCSIFNETMASK failed: {}",
                last_err
            )));
        }

        info!(
            "Interface '{}' configured with IP {} and netmask {}",
            ifname, ip, netmask
        );
        Ok(())
    }

    /// Gives the interface the IPv6 address of `vip`, or takes it away.
    pub fn change_ipv6(
        ifname: &str,
        vip: [u8; 4],
        add: bool,
    ) -> std::result::Result<(), NetlinkError> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        // SAFETY: a plain call; the result is checked before it is used.
        let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(NetlinkError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: the descriptor is new and has no other owner.
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        let name = std::ffi::CString::new(ifname)
            .map_err(|_| NetlinkError::InterfaceNotFound(ifname.to_string()))?;
        // SAFETY: `name` is a C string that lives through the call.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(NetlinkError::InterfaceNotFound(ifname.to_string()));
        }
        /// `struct in6_ifreq` of the kernel.
        #[repr(C)]
        struct Request {
            address: [u8; 16],
            prefix: u32,
            index: libc::c_int,
        }
        let request = Request {
            address: crate::ethernet::ipv6_for_vip(vip),
            prefix: 64,
            index: index as libc::c_int,
        };
        let operation = if add {
            libc::SIOCSIFADDR
        } else {
            libc::SIOCDIFADDR
        };
        // SAFETY: the kernel only reads `request`, which has the layout that it expects.
        if unsafe { libc::ioctl(socket.as_raw_fd(), operation as _, &request) } < 0 {
            let error = std::io::Error::last_os_error();
            return match error.raw_os_error() {
                Some(libc::EEXIST) if add => Ok(()),
                Some(libc::EADDRNOTAVAIL) if !add => Ok(()),
                Some(libc::EPERM | libc::EACCES) => {
                    Err(NetlinkError::PermissionDenied(error.to_string()))
                }
                _ => Err(NetlinkError::IoctlFailed(format!("IPv6 address: {error}"))),
            };
        }
        Ok(())
    }

    pub fn set_mtu(ifname: &str, mtu: u16) -> std::result::Result<(), NetlinkError> {
        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if sock < 0 {
            return Err(NetlinkError::Io(std::io::Error::last_os_error()));
        }

        struct SockCloser(libc::c_int);
        impl Drop for SockCloser {
            fn drop(&mut self) {
                unsafe { libc::close(self.0) };
            }
        }
        let _guard = SockCloser(sock);

        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        Self::copy_ifname(ifname, &mut ifr.ifr_name)?;
        ifr.ifr_ifru.ifru_mtu = mtu as libc::c_int;

        let res = unsafe { libc::ioctl(sock, libc::SIOCSIFMTU as _, &ifr) };
        if res < 0 {
            let last_err = std::io::Error::last_os_error();
            if last_err.raw_os_error() == Some(libc::EPERM)
                || last_err.raw_os_error() == Some(libc::EACCES)
            {
                return Err(NetlinkError::PermissionDenied(last_err.to_string()));
            }
            if last_err.raw_os_error() == Some(libc::ENODEV) {
                return Err(NetlinkError::InterfaceNotFound(ifname.to_string()));
            }
            return Err(NetlinkError::IoctlFailed(format!(
                "SIOCSIFMTU failed: {}",
                last_err
            )));
        }

        debug!("Interface '{}' MTU set to {}", ifname, mtu);
        Ok(())
    }

    pub fn set_up(ifname: &str) -> std::result::Result<(), NetlinkError> {
        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if sock < 0 {
            return Err(NetlinkError::Io(std::io::Error::last_os_error()));
        }

        struct SockCloser(libc::c_int);
        impl Drop for SockCloser {
            fn drop(&mut self) {
                unsafe { libc::close(self.0) };
            }
        }
        let _guard = SockCloser(sock);

        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        Self::copy_ifname(ifname, &mut ifr.ifr_name)?;

        let res = unsafe { libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut ifr) };
        if res < 0 {
            let last_err = std::io::Error::last_os_error();
            return Err(NetlinkError::IoctlFailed(format!(
                "SIOCGIFFLAGS failed: {}",
                last_err
            )));
        }

        let current_flags = unsafe { ifr.ifr_ifru.ifru_flags };
        let new_flags = current_flags | (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        ifr.ifr_ifru.ifru_flags = new_flags;

        let res_set = unsafe { libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &ifr) };
        if res_set < 0 {
            let last_err = std::io::Error::last_os_error();
            if last_err.raw_os_error() == Some(libc::EPERM)
                || last_err.raw_os_error() == Some(libc::EACCES)
            {
                return Err(NetlinkError::PermissionDenied(last_err.to_string()));
            }
            return Err(NetlinkError::IoctlFailed(format!(
                "SIOCSIFFLAGS failed: {}",
                last_err
            )));
        }

        info!("Interface '{}' up (IFF_UP | IFF_RUNNING)", ifname);
        Ok(())
    }

    pub fn set_mac_address(ifname: &str, mac: [u8; 6]) -> std::result::Result<(), NetlinkError> {
        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if sock < 0 {
            return Err(NetlinkError::Io(std::io::Error::last_os_error()));
        }

        struct SockCloser(libc::c_int);
        impl Drop for SockCloser {
            fn drop(&mut self) {
                unsafe { libc::close(self.0) };
            }
        }
        let _guard = SockCloser(sock);

        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        Self::copy_ifname(ifname, &mut ifr.ifr_name)?;

        unsafe {
            ifr.ifr_ifru.ifru_hwaddr.sa_family = libc::ARPHRD_ETHER;
            for (i, &b) in mac.iter().enumerate() {
                ifr.ifr_ifru.ifru_hwaddr.sa_data[i] = b as libc::c_char;
            }
        }

        let res = unsafe { libc::ioctl(sock, libc::SIOCSIFHWADDR as _, &ifr) };
        if res < 0 {
            let last_err = std::io::Error::last_os_error();
            if last_err.raw_os_error() == Some(libc::EPERM)
                || last_err.raw_os_error() == Some(libc::EACCES)
            {
                return Err(NetlinkError::PermissionDenied(last_err.to_string()));
            }
            if last_err.raw_os_error() == Some(libc::ENODEV) {
                return Err(NetlinkError::InterfaceNotFound(ifname.to_string()));
            }
            return Err(NetlinkError::IoctlFailed(format!(
                "SIOCSIFHWADDR failed: {}",
                last_err
            )));
        }

        info!(
            "Interface '{}' MAC address set to {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            ifname, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );
        Ok(())
    }

    /// Reads the MAC via ioctl (`SIOCGIFHWADDR`), not sysfs: sysfs reflects the
    /// namespace it was mounted in, so a daemon in a new network namespace would
    /// see a stale list. The daemon checks the VIP-derived MAC with it; without
    /// that check the data plane would silently drop every locally sourced frame.
    pub fn current_mac(ifname: &str) -> std::result::Result<[u8; 6], NetlinkError> {
        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if sock < 0 {
            return Err(NetlinkError::Io(std::io::Error::last_os_error()));
        }

        struct SockCloser(libc::c_int);
        impl Drop for SockCloser {
            fn drop(&mut self) {
                unsafe { libc::close(self.0) };
            }
        }
        let _guard = SockCloser(sock);

        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        Self::copy_ifname(ifname, &mut ifr.ifr_name)?;

        let res = unsafe { libc::ioctl(sock, libc::SIOCGIFHWADDR as _, &mut ifr) };
        if res < 0 {
            let last_err = std::io::Error::last_os_error();
            if last_err.raw_os_error() == Some(libc::ENODEV) {
                return Err(NetlinkError::InterfaceNotFound(ifname.to_string()));
            }
            return Err(NetlinkError::IoctlFailed(format!(
                "SIOCGIFHWADDR failed: {}",
                last_err
            )));
        }

        let mut mac = [0u8; 6];
        for (i, b) in mac.iter_mut().enumerate() {
            *b = unsafe { ifr.ifr_ifru.ifru_hwaddr.sa_data[i] } as u8;
        }
        Ok(mac)
    }

    fn copy_ifname(
        ifname: &str,
        dest: &mut [libc::c_char; libc::IFNAMSIZ],
    ) -> std::result::Result<(), NetlinkError> {
        let bytes = ifname.as_bytes();
        if bytes.len() >= libc::IFNAMSIZ {
            return Err(NetlinkError::IoctlFailed(format!(
                "The interface name '{}' is over the limit IFNAMSIZ",
                ifname
            )));
        }
        for (i, &b) in bytes.iter().enumerate() {
            dest[i] = b as libc::c_char;
        }
        dest[bytes.len()] = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nonexistent_interface_error_classification() {
        let res = InterfaceConfigurator::set_ip_and_netmask(
            "nonexistent999",
            Ipv4Addr::new(26, 0, 0, 1),
            Ipv4Addr::new(255, 0, 0, 0),
        );

        assert!(res.is_err());
        match res.unwrap_err() {
            NetlinkError::PermissionDenied(_) | NetlinkError::InterfaceNotFound(_) => {}
            other => panic!("Unexpected error type: {:?}", other),
        }
    }

    #[test]
    fn test_ifname_overflow_check() {
        let long_name = "a".repeat(libc::IFNAMSIZ + 1);
        let res = InterfaceConfigurator::set_up(&long_name);
        assert!(res.is_err());
    }
}
