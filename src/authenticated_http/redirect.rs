use std::{net::IpAddr, time::Duration};

use reqwest::{Response, header};

pub(super) async fn download(
    response: &Response,
    timeout_seconds: u64,
) -> Result<Response, &'static str> {
    tokio::time::timeout(
        Duration::from_secs(timeout_seconds),
        fetch(response, timeout_seconds),
    )
    .await
    .map_err(|_| "redirect_timeout")?
}

async fn fetch(response: &Response, timeout_seconds: u64) -> Result<Response, &'static str> {
    let location = response
        .headers()
        .get(header::LOCATION)
        .ok_or("redirect_missing_location")?
        .to_str()
        .map_err(|_| "redirect_invalid_location")?;
    let url = response
        .url()
        .join(location)
        .map_err(|_| "redirect_invalid_url")?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port_or_known_default() != Some(443)
    {
        return Err("redirect_invalid_destination");
    }
    let mut client = super::client_builder().timeout(Duration::from_secs(timeout_seconds));
    match url.host().ok_or("redirect_invalid_destination")? {
        url::Host::Domain(host) => {
            let addresses = tokio::net::lookup_host((host, 443))
                .await
                .map_err(|_| "redirect_dns_failed")?
                .collect::<Vec<_>>();
            if addresses.is_empty() || addresses.iter().any(|address| !is_public(address.ip())) {
                return Err("redirect_non_public_address");
            }
            client = client.resolve_to_addrs(host, &addresses);
        }
        url::Host::Ipv4(ip) if is_public(ip.into()) => {}
        url::Host::Ipv6(ip) if is_public(ip.into()) => {}
        _ => return Err("redirect_non_public_address"),
    }
    client
        .build()
        .map_err(|_| "redirect_client_failed")?
        .get(url)
        .send()
        .await
        .map_err(|error| crate::diagnostics::http_class(&error))
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !matches!(
            ip.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(ip) => {
            matches!(ip.segments(), [0x2000..=0x3fff, ..])
                && !matches!(
                    ip.segments(),
                    [0x2001, 0..=0x01ff | 0x0db8, ..] | [0x2002, ..] | [0x3fff, ..]
                )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn download_destinations_must_have_public_addresses() {
        for address in [
            "127.0.0.1",
            "10.0.0.1",
            "100.100.100.200",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.0.1",
            "198.18.0.1",
            "224.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "64:ff9b::a00:1",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
            "2002:a00:1::",
        ] {
            assert!(!is_public(address.parse().unwrap()), "{address}");
        }
        for address in ["1.1.1.1", "2606:4700:4700::1111"] {
            assert!(is_public(address.parse().unwrap()), "{address}");
        }
    }
}
