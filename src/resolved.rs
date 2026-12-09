//! Full tunnel: send all DNS queries to the VPN link through systemd-resolved's D-Bus API (what
//! `resolvectl domain <if> '~.'` and `resolvectl default-route <if> yes` do). With split-DNS domains only those
//! (`~corp.example`) go there and the link is not a default route. The VPN's DNS servers themselves reach the
//! system through charon's resolve plugin and resolvconf(8); this only adds the routing. resolved accepts these calls
//! from root without asking polkit, so they run before the privilege drop. Without resolved there is nothing to route:
//! resolvconf then makes the VPN servers the system's servers anyway.

use crate::net::DnsName;

#[zbus::proxy(
    interface = "org.freedesktop.resolve1.Manager",
    default_service = "org.freedesktop.resolve1",
    default_path = "/org/freedesktop/resolve1"
)]
trait Manager {
    fn set_link_domains(&self, ifindex: i32, domains: &[(&str, bool)]) -> zbus::Result<()>;
    fn set_link_default_route(&self, ifindex: i32, enable: bool) -> zbus::Result<()>;
}

/// The routing-only domains for the link: every query ("."), or just `domains`.
fn routing_domains(domains: &[DnsName]) -> Vec<(&str, bool)> {
    if domains.is_empty() {
        vec![(".", true)]
    } else {
        domains.iter().map(|d| (d.as_str(), true)).collect()
    }
}

/// Route DNS queries to interface `ifindex`: all of them, or only those for `domains`.
pub fn route_queries(ifindex: u32, domains: &[DnsName]) -> Result<(), String> {
    let conn = zbus::blocking::Connection::system().map_err(|e| format!("system D-Bus: {e}"))?;
    let m = ManagerProxyBlocking::new(&conn).map_err(|e| format!("systemd-resolved: {e}"))?;
    let i = ifindex as i32;
    m.set_link_domains(i, &routing_domains(domains))
        .map_err(|e| format!("systemd-resolved SetLinkDomains: {e}"))?;
    m.set_link_default_route(i, domains.is_empty())
        .map_err(|e| format!("systemd-resolved SetLinkDefaultRoute: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_queries_route_to_the_vpn() {
        assert_eq!(routing_domains(&[]), [(".", true)]);
    }

    #[test]
    fn split_dns_routes_only_the_listed_domains() {
        let d: Vec<DnsName> = vec![
            "corp.example".parse().unwrap(),
            "Intra.Net.".parse().unwrap(),
        ];
        assert_eq!(
            routing_domains(&d),
            [("corp.example", true), ("intra.net", true)]
        );
    }
}
