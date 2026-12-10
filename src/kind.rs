//! Device types: a best guess at what each device is.
//!
//! Devices rarely say what they are, but they leave clues. A printer answers
//! on the printing ports, an iPhone on its sync port, a Chromecast on the
//! Google Cast ports, and the hardware maker narrows things down further.
//! This file weighs those clues in a fixed order and picks one type.
//!
//! It's a guess, and the report says so. Giving a device your own name with
//! `netscan label` always wins over the guess.

use serde::Serialize;

use crate::report::Device;

/// What kind of device something probably is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Router,
    ThisPc,
    Computer,
    PhoneOrTablet,
    Printer,
    Camera,
    TvOrStreamer,
    SmartHome,
    MediaServer,
    Unknown,
}

impl DeviceKind {
    /// A short label for the report.
    pub fn label(self) -> &'static str {
        match self {
            DeviceKind::Router => "Router",
            DeviceKind::ThisPc => "This PC",
            DeviceKind::Computer => "Computer",
            DeviceKind::PhoneOrTablet => "Phone or tablet",
            DeviceKind::Printer => "Printer",
            DeviceKind::Camera => "Camera",
            DeviceKind::TvOrStreamer => "TV or streamer",
            DeviceKind::SmartHome => "Smart-home device",
            DeviceKind::MediaServer => "Media server",
            DeviceKind::Unknown => "Unknown",
        }
    }

    /// A small picture for the results page.
    pub fn icon(self) -> &'static str {
        match self {
            DeviceKind::Router => "\u{1F4E1}",          // satellite antenna
            DeviceKind::ThisPc => "\u{1F5A5}\u{FE0F}",  // desktop computer
            DeviceKind::Computer => "\u{1F4BB}",        // laptop
            DeviceKind::PhoneOrTablet => "\u{1F4F1}",   // mobile phone
            DeviceKind::Printer => "\u{1F5A8}\u{FE0F}", // printer
            DeviceKind::Camera => "\u{1F4F7}",          // camera
            DeviceKind::TvOrStreamer => "\u{1F4FA}",    // television
            DeviceKind::SmartHome => "\u{1F4A1}",       // light bulb
            DeviceKind::MediaServer => "\u{1F39E}\u{FE0F}", // film frames
            DeviceKind::Unknown => "\u{2753}",          // question mark
        }
    }
}

/// Makers that mostly build the Wi-Fi chips inside smart plugs, bulbs and
/// sensors. Compared in lower case against the start of the maker's name.
const SMART_HOME_MAKERS: &[&str] = &[
    "espressif",
    "tuya",
    "shenzhen",
    "hangzhou",
    "ring",
    "nest",
    "ecobee",
    "philips lighting",
    "signify",
    "lifx",
    "wyze",
    "sonoff",
    "itead",
];

/// Makers whose network devices are mostly TVs and streaming sticks.
const TV_MAKERS: &[&str] = &["roku", "vizio", "tcl", "hisense", "lg electronics"];

/// Words in a device's name that give its type away. Hints of three letters
/// or fewer must be a whole word of the name (so "pc" matches "Will-PC" but
/// not "epcot"); longer ones may appear anywhere in it.
const NAME_HINTS: &[(&str, DeviceKind)] = &[
    ("iphone", DeviceKind::PhoneOrTablet),
    ("ipad", DeviceKind::PhoneOrTablet),
    ("android", DeviceKind::PhoneOrTablet),
    ("galaxy", DeviceKind::PhoneOrTablet),
    ("pixel", DeviceKind::PhoneOrTablet),
    ("printer", DeviceKind::Printer),
    ("laserjet", DeviceKind::Printer),
    ("officejet", DeviceKind::Printer),
    ("deskjet", DeviceKind::Printer),
    ("epson", DeviceKind::Printer),
    ("brother", DeviceKind::Printer),
    ("camera", DeviceKind::Camera),
    ("cam", DeviceKind::Camera),
    ("roku", DeviceKind::TvOrStreamer),
    ("chromecast", DeviceKind::TvOrStreamer),
    ("appletv", DeviceKind::TvOrStreamer),
    ("apple-tv", DeviceKind::TvOrStreamer),
    ("firetv", DeviceKind::TvOrStreamer),
    ("fire-tv", DeviceKind::TvOrStreamer),
    ("tv", DeviceKind::TvOrStreamer),
    ("desktop", DeviceKind::Computer),
    ("laptop", DeviceKind::Computer),
    ("macbook", DeviceKind::Computer),
    ("imac", DeviceKind::Computer),
    ("pc", DeviceKind::Computer),
    ("plex", DeviceKind::MediaServer),
    ("nas", DeviceKind::MediaServer),
];

/// Guesses what `device` is. The checks run from most to least certain:
/// what we already know (router, this PC), then ports that only one kind of
/// device opens, then the device's name, then its maker, then weaker port
/// clues.
pub fn guess(device: &Device) -> DeviceKind {
    match device.role {
        Some("router") => return DeviceKind::Router,
        Some("this PC") => return DeviceKind::ThisPc,
        _ => {}
    }
    let has = |port: u16| device.open_ports.iter().any(|p| p.port == port);

    // Ports that point to one kind of device.
    if has(9100) || has(631) {
        return DeviceKind::Printer;
    }
    if has(554) {
        return DeviceKind::Camera;
    }
    if has(62078) {
        return DeviceKind::PhoneOrTablet;
    }
    if has(8008) || has(8009) || has(7000) {
        return DeviceKind::TvOrStreamer;
    }
    if has(32400) {
        return DeviceKind::MediaServer;
    }

    // The device's own name. Hostnames often end in the router's domain, like
    // "living-room-tv.lan", so only the first part is checked.
    if let Some(name) = &device.name {
        let host = name.split('.').next().unwrap_or(name).to_lowercase();
        if let Some((_, kind)) = NAME_HINTS.iter().find(|(hint, _)| name_has(&host, hint)) {
            return *kind;
        }
    }

    // The hardware maker.
    if let Some(maker) = &device.maker {
        let maker = maker.to_lowercase();
        if SMART_HOME_MAKERS.iter().any(|m| maker.starts_with(m)) {
            return DeviceKind::SmartHome;
        }
        if TV_MAKERS.iter().any(|m| maker.starts_with(m)) {
            return DeviceKind::TvOrStreamer;
        }
    }

    // Weaker clues.
    if has(1883) {
        return DeviceKind::SmartHome;
    }
    if has(135) || has(139) || has(445) || has(3389) || has(22) {
        return DeviceKind::Computer;
    }
    if device.private_mac {
        // Phones, tablets and laptops make up addresses; phones are the most
        // common of the three on a home network.
        return DeviceKind::PhoneOrTablet;
    }
    DeviceKind::Unknown
}

/// True if `host` contains `hint` by the rule described on [`NAME_HINTS`].
/// A short hint may be followed by digits, as in "cam2" or "tv1".
fn name_has(host: &str, hint: &str) -> bool {
    if hint.len() > 3 {
        return host.contains(hint);
    }
    host.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| {
            word.strip_prefix(hint)
                .is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit()))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arp::MacAddr;
    use crate::report::OpenPort;

    fn device(ports: &[u16]) -> Device {
        Device {
            open_ports: ports
                .iter()
                .map(|&port| {
                    let known = crate::ports::describe(port);
                    OpenPort {
                        port,
                        service: known.name,
                        note: known.note,
                        concern: known.concern,
                    }
                })
                .collect(),
            ..Device::new("192.168.1.9".parse().unwrap())
        }
    }

    #[test]
    fn roles_win_over_everything() {
        let mut d = device(&[9100]);
        d.role = Some("router");
        assert_eq!(guess(&d), DeviceKind::Router);
        d.role = Some("this PC");
        assert_eq!(guess(&d), DeviceKind::ThisPc);
    }

    #[test]
    fn telling_ports_identify_the_device() {
        assert_eq!(guess(&device(&[80, 9100])), DeviceKind::Printer);
        assert_eq!(guess(&device(&[554])), DeviceKind::Camera);
        assert_eq!(guess(&device(&[62078])), DeviceKind::PhoneOrTablet);
        assert_eq!(guess(&device(&[8009])), DeviceKind::TvOrStreamer);
        assert_eq!(guess(&device(&[32400])), DeviceKind::MediaServer);
        assert_eq!(guess(&device(&[135, 445])), DeviceKind::Computer);
    }

    #[test]
    fn names_and_makers_are_used_when_ports_say_nothing() {
        let mut d = device(&[]);
        d.name = Some("Living-Room-Roku.lan".into());
        assert_eq!(guess(&d), DeviceKind::TvOrStreamer);

        let mut d = device(&[80]);
        d.maker = Some("Espressif".into());
        assert_eq!(guess(&d), DeviceKind::SmartHome);
    }

    #[test]
    fn short_name_hints_must_be_whole_words() {
        assert!(name_has("cameron-pc", "pc"));
        assert!(!name_has("cameron-pc", "cam"));
        assert!(name_has("garage-cam2", "cam"));
        assert!(!name_has("epcot", "pc"));
        assert!(name_has("desktop-4f2k", "desktop"));
    }

    #[test]
    fn private_addresses_suggest_a_phone_and_nothing_means_unknown() {
        let mut d = device(&[]);
        d.mac = MacAddr::parse("3a:1f:00:aa:bb:cc");
        d.private_mac = true;
        assert_eq!(guess(&d), DeviceKind::PhoneOrTablet);
        assert_eq!(guess(&device(&[])), DeviceKind::Unknown);
    }

    #[test]
    fn every_kind_has_a_label_and_an_icon() {
        for kind in [
            DeviceKind::Router,
            DeviceKind::ThisPc,
            DeviceKind::Computer,
            DeviceKind::PhoneOrTablet,
            DeviceKind::Printer,
            DeviceKind::Camera,
            DeviceKind::TvOrStreamer,
            DeviceKind::SmartHome,
            DeviceKind::MediaServer,
            DeviceKind::Unknown,
        ] {
            assert!(!kind.label().is_empty());
            assert!(!kind.icon().is_empty());
        }
    }
}
