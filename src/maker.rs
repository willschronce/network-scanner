//! Device makers: who built a device, from its hardware (MAC) address.
//!
//! The first three bytes of a factory-set MAC address identify the company
//! that made the network chip. The IEEE, the standards body that hands out
//! these blocks, publishes the list of who owns each one. The `oui-data`
//! library builds that list into the program, so lookups work offline.
//!
//! Two limits worth knowing:
//! - The list names the company that registered the block, which is often
//!   the maker of the Wi-Fi chip rather than the brand on the box.
//! - Phones and laptops often use a made-up "private" MAC address (see
//!   `MacAddr::is_randomized`), which has no maker to look up.

use crate::arp::MacAddr;

/// The longest maker name we show, so the report's columns stay tidy.
const MAX_LEN: usize = 24;

/// Looks up the company that made a device's network hardware, in a short
/// readable form like "Apple" or "TP-LINK". Returns nothing for made-up
/// (private) addresses, group addresses and blocks the IEEE list doesn't have.
pub fn lookup(mac: MacAddr) -> Option<String> {
    if mac.is_randomized() || mac.is_group() || mac.is_zero() {
        return None;
    }
    let b = mac.0;
    // The library expects upper-case hex with no separators, like "001A2B3C4D5E".
    let hex = format!(
        "{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    );
    oui_data::lookup(&hex).map(|record| short_name(record.organization()))
}

/// Words that only describe a company's legal form or type, like "Inc." or
/// "Co., Ltd.", written without dots or commas. They're trimmed off the end
/// of a name: "Apple, Inc." becomes "Apple".
const LEGAL_WORDS: &[&str] = &[
    "inc",
    "incorporated",
    "co",
    "coltd",
    "ltd",
    "limited",
    "llc",
    "corp",
    "corporation",
    "company",
    "gmbh",
    "ag",
    "sa",
    "sas",
    "bv",
    "nv",
    "plc",
    "pte",
    "pty",
    "srl",
    "spa",
    "oy",
    "ab",
    "as",
    "kk",
    "technologies",
    "technology",
    "electronics",
    "electronic",
    "international",
];

/// Shortens an official company name for display, for example
/// "SAMSUNG ELECTRO-MECHANICS(THAILAND) CO., LTD." stays recognisable while
/// "Apple, Inc." becomes "Apple" and "TP-LINK TECHNOLOGIES CO.,LTD." becomes
/// "TP-LINK".
pub fn short_name(official: &str) -> String {
    let mut words: Vec<&str> = official
        .split([' ', ','])
        .filter(|w| !w.is_empty())
        .collect();
    // Drop legal words from the end, but always keep at least one word.
    while words.len() > 1 {
        let last: String = words[words.len() - 1]
            .chars()
            .filter(|c| c.is_alphanumeric())
            .collect::<String>()
            .to_lowercase();
        if last.is_empty() || LEGAL_WORDS.contains(&last.as_str()) {
            words.pop();
        } else {
            break;
        }
    }
    let name = words.join(" ");
    let name = name.trim_end_matches(['.', ',', ' ']);
    if name.chars().count() > MAX_LEN {
        let cut: String = name.chars().take(MAX_LEN - 3).collect();
        format!("{}...", cut.trim_end())
    } else {
        name.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(text: &str) -> MacAddr {
        MacAddr::parse(text).unwrap()
    }

    #[test]
    fn known_makers_are_found() {
        // 00:03:93 is one of Apple's blocks; 00:00:00 is Xerox's, the very first.
        assert_eq!(lookup(mac("00:03:93:12:34:56")).as_deref(), Some("Apple"));
        assert_eq!(lookup(mac("00:00:00:12:34:56")).as_deref(), Some("XEROX"));
    }

    #[test]
    fn private_and_group_addresses_have_no_maker() {
        assert_eq!(lookup(mac("3a:1f:00:aa:bb:cc")), None);
        assert_eq!(lookup(mac("01:00:5e:00:00:16")), None);
        assert_eq!(lookup(mac("00:00:00:00:00:00")), None);
    }

    #[test]
    fn company_names_are_shortened() {
        assert_eq!(short_name("Apple, Inc."), "Apple");
        assert_eq!(short_name("TP-LINK TECHNOLOGIES CO.,LTD."), "TP-LINK");
        assert_eq!(short_name("Samsung Electronics Co.,Ltd"), "Samsung");
        assert_eq!(short_name("Google, Inc."), "Google");
        assert_eq!(
            short_name("Raspberry Pi Trading Ltd"),
            "Raspberry Pi Trading"
        );
        assert_eq!(short_name("Intel Corporate"), "Intel Corporate");
        // A name made only of legal words keeps its first word.
        assert_eq!(short_name("Technologies Inc."), "Technologies");
    }

    #[test]
    fn very_long_names_are_cut() {
        let name = short_name("Shenzhen Extremely Long Example Manufacturing Works");
        assert!(name.chars().count() <= MAX_LEN);
        assert!(name.ends_with("..."));
    }
}
