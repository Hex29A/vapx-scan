//! Scores devices for Axis confidence based on collected hints. Ported from
//! Go `internal/classify`.

use crate::arp::Table;
use crate::model::{Confidence, Device};

/// Known Axis Communications OUI prefixes (colon-separated, lowercase).
const AXIS_OUIS: &[&str] = &["00:40:8c", "ac:cc:8e", "b8:a4:4f", "e8:27:25"];

/// Sets the `confidence` field on each device based on accumulated hints,
/// enriching MAC information from the ARP table where available.
pub fn classify(devices: &mut [Device], arp_table: &Table) {
    for d in devices.iter_mut() {
        // Enrich MAC from ARP table if not already set.
        if d.hints.mac.is_empty() {
            if let Some(mac) = arp_table.get(&d.ip) {
                d.hints.mac = mac.clone();
            }
        }

        let mut score = 0;

        if contains_ci(&d.hints.ssdp_server, "axis") {
            score += 1;
        }
        if contains_ci(&d.hints.server_header, "axis") {
            score += 1;
        }
        if !d.hints.body_markers.is_empty() {
            score += 1;
        }
        if !d.hints.mac.is_empty() && is_axis_oui(&d.hints.mac) {
            score += 1;
        }
        if d.hints.axis_cgi {
            score += 2; // Definitive signal — strong weight.
        }

        d.confidence = match score {
            s if s >= 3 => Confidence::High,
            2 => Confidence::Medium,
            1 => Confidence::Low,
            _ => Confidence::None,
        };
    }
}

fn contains_ci(s: &str, substr: &str) -> bool {
    s.to_lowercase().contains(&substr.to_lowercase())
}

fn is_axis_oui(mac: &str) -> bool {
    let mac = mac.to_lowercase();
    AXIS_OUIS.iter().any(|oui| mac.starts_with(oui))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arp::Table;
    use std::net::IpAddr;

    // The MA-L assignments to Axis Communications AB in the IEEE registry.
    #[test]
    fn oui_list_matches_ieee_registry() {
        for mac in [
            "00:40:8c:00:00:01",
            "ac:cc:8e:00:00:01",
            "b8:a4:4f:00:00:01",
            "E8:27:25:00:00:01",
        ] {
            assert!(is_axis_oui(mac), "{mac} is Axis");
        }
        for mac in [
            "d4:81:d7:00:00:01",
            "e4:3a:6e:00:00:01",
            "00:1a:07:00:00:01",
            "5c:f9:6a:00:00:01",
        ] {
            assert!(!is_axis_oui(mac), "{mac} belongs to another vendor");
        }
    }

    fn dev(ip: &str) -> Device {
        Device::new(ip.parse::<IpAddr>().unwrap(), "test")
    }

    #[test]
    fn axis_cgi_scores_high_alone_with_one_more() {
        let mut d = dev("192.0.2.1");
        d.hints.axis_cgi = true;
        d.hints.body_markers = vec!["AXIS".into()]; // +1, axis_cgi +2 => 3 = high
        let mut v = vec![d];
        classify(&mut v, &Table::new());
        assert_eq!(v[0].confidence, Confidence::High);
    }

    #[test]
    fn single_hint_is_low() {
        let mut d = dev("192.0.2.2");
        d.hints.ssdp_server = "AXIS/1.0".into();
        let mut v = vec![d];
        classify(&mut v, &Table::new());
        assert_eq!(v[0].confidence, Confidence::Low);
    }

    #[test]
    fn no_hints_is_none() {
        let mut v = vec![dev("192.0.2.3")];
        classify(&mut v, &Table::new());
        assert_eq!(v[0].confidence, Confidence::None);
    }

    #[test]
    fn oui_from_arp_counts() {
        let mut table = Table::new();
        table.insert("192.0.2.4".parse().unwrap(), "b8:a4:4f:00:11:22".into());
        let mut v = vec![dev("192.0.2.4")];
        classify(&mut v, &table);
        // OUI match = 1 hint => low
        assert_eq!(v[0].confidence, Confidence::Low);
        assert_eq!(v[0].hints.mac, "b8:a4:4f:00:11:22");
    }

    #[test]
    fn two_hints_medium() {
        let mut d = dev("192.0.2.5");
        d.hints.ssdp_server = "AXIS".into();
        d.hints.server_header = "Axis/2".into();
        let mut v = vec![d];
        classify(&mut v, &Table::new());
        assert_eq!(v[0].confidence, Confidence::Medium);
    }
}
