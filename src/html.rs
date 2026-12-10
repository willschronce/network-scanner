//! The results page: the full report as one HTML file.
//!
//! The page is self-contained (its styles and the little script that sorts
//! and filters the device table are inside the file), so it opens offline,
//! can be emailed or kept as a record, and never loads anything from the
//! internet. A Content-Security-Policy line tells the browser to enforce
//! that.
//!
//! Device names come from the network, and anyone can name a device
//! anything, including text that looks like HTML. So every piece of text
//! that came from a scan goes through [`escape`] before it's written into
//! the page.

use std::collections::BTreeMap;
use std::fmt::Write;

use crate::findings::{self, Severity};
use crate::history::{self, Comparison};
use crate::kind::DeviceKind;
use crate::ports::Concern;
use crate::report::{OpenPort, ScanReport};

/// Makes text safe to place inside HTML, so a device named
/// `<script>` shows up as that text instead of running.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

const STYLE: &str = r#"
:root {
  --bg: #f6f7f9; --card: #ffffff; --text: #1d2330; --muted: #5d6677;
  --line: #e2e5ea; --accent: #2f6fed;
  --high: #c62828; --high-bg: #fdecea; --medium: #b26a00; --medium-bg: #fff4e0;
  --low: #3b6ea8; --low-bg: #e8f0fb; --ok: #2e7d32; --ok-bg: #e8f5e9;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #12151b; --card: #1b2029; --text: #e6e9ef; --muted: #9aa3b2;
    --line: #2b313d; --accent: #6d9cff;
    --high: #ff8a80; --high-bg: #3a1d1d; --medium: #ffcc80; --medium-bg: #3a2e1a;
    --low: #9ec3ff; --low-bg: #1c2a3d; --ok: #a5d6a7; --ok-bg: #1d3320;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text);
  font: 15px/1.5 "Segoe UI", system-ui, -apple-system, Roboto, sans-serif; }
main { max-width: 1100px; margin: 0 auto; padding: 32px 20px 48px; }
header h1 { margin: 0; font-size: 26px; }
header p { margin: 4px 0 0; color: var(--muted); }
h2 { font-size: 18px; margin: 32px 0 12px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-top: 24px; }
.card { background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 14px 16px; }
.card .num { font-size: 28px; font-weight: 600; }
.card .lbl { color: var(--muted); font-size: 13px; }
.pill { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; }
.high { color: var(--high); background: var(--high-bg); }
.medium { color: var(--medium); background: var(--medium-bg); }
.low { color: var(--low); background: var(--low-bg); }
.ok { color: var(--ok); background: var(--ok-bg); }
.finding { background: var(--card); border: 1px solid var(--line); border-left-width: 4px;
  border-radius: 8px; padding: 12px 16px; margin-bottom: 10px; }
.finding.sev-high { border-left-color: var(--high); }
.finding.sev-medium { border-left-color: var(--medium); }
.finding.sev-low { border-left-color: var(--low); }
.finding h3 { margin: 0 0 4px; font-size: 15px; }
.finding .who { color: var(--muted); font-weight: 400; }
.finding p { margin: 4px 0; }
.finding .todo { color: var(--muted); }
.notice { background: var(--card); border: 1px solid var(--line); border-radius: 8px; padding: 12px 16px; }
ul.changes { background: var(--card); border: 1px solid var(--line); border-radius: 8px; margin: 0; padding: 12px 16px 12px 36px; }
.tablewrap { overflow-x: auto; background: var(--card); border: 1px solid var(--line); border-radius: 10px; }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; padding: 9px 12px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { font-size: 12px; text-transform: uppercase; letter-spacing: .04em; color: var(--muted);
  cursor: pointer; user-select: none; white-space: nowrap; }
tr:last-child td { border-bottom: none; }
td.icon { font-size: 20px; width: 36px; }
.sub { color: var(--muted); font-size: 13px; }
.mono { font-family: Consolas, "SF Mono", Menlo, monospace; font-size: 13px; }
.port { display: inline-block; margin: 0 4px 4px 0; padding: 1px 7px; border-radius: 6px;
  border: 1px solid var(--line); font-size: 12px; white-space: nowrap; }
.port.caution { border-color: var(--medium); color: var(--medium); }
input[type=search] { width: 100%; max-width: 320px; padding: 8px 10px; margin-bottom: 10px;
  border: 1px solid var(--line); border-radius: 8px; background: var(--card); color: var(--text); font: inherit; }
dl.glossary { display: grid; grid-template-columns: max-content 1fr; gap: 6px 16px; margin: 0;
  background: var(--card); border: 1px solid var(--line); border-radius: 8px; padding: 12px 16px; }
dl.glossary dt { font-weight: 600; }
dl.glossary dd { margin: 0; color: var(--muted); }
footer { margin-top: 40px; color: var(--muted); font-size: 13px; }
code { font-family: Consolas, "SF Mono", Menlo, monospace; font-size: 13px;
  background: var(--bg); border: 1px solid var(--line); border-radius: 4px; padding: 0 4px; }
"#;

/// Sorts the device table when a column heading is clicked, and filters it
/// as you type in the search box. Plain JavaScript, no libraries.
const SCRIPT: &str = r#"
(function () {
  var table = document.getElementById('devices');
  var search = document.getElementById('search');
  if (!table) return;
  var body = table.tBodies[0];
  search.addEventListener('input', function () {
    var q = search.value.toLowerCase();
    Array.prototype.forEach.call(body.rows, function (row) {
      row.style.display = row.textContent.toLowerCase().indexOf(q) === -1 ? 'none' : '';
    });
  });
  Array.prototype.forEach.call(table.tHead.rows[0].cells, function (th, col) {
    var ascending = true;
    th.addEventListener('click', function () {
      var rows = Array.prototype.slice.call(body.rows);
      rows.sort(function (a, b) {
        var x = a.cells[col].getAttribute('data-sort') || a.cells[col].textContent;
        var y = b.cells[col].getAttribute('data-sort') || b.cells[col].textContent;
        var nx = Number(x), ny = Number(y);
        var r = (!isNaN(nx) && !isNaN(ny)) ? nx - ny : x.localeCompare(y);
        return ascending ? r : -r;
      });
      ascending = !ascending;
      rows.forEach(function (row) { body.appendChild(row); });
    });
  });
})();
"#;

fn severity_class(severity: Severity) -> &'static str {
    match severity {
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
    }
}

/// Builds the whole results page for `report`.
pub fn render(report: &ScanReport) -> String {
    let mut out = String::new();
    let when = history::format_time(report.scanned_at);
    let title = format!("netscan report: {} ({})", report.target, when);

    let _ = write!(
        out,
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; \
         style-src 'unsafe-inline'; script-src 'unsafe-inline'\">\n\
         <title>{}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<main>\n",
        escape(&title)
    );

    // Header.
    let mut from = String::new();
    if let (Some(adapter), Some(ip)) = (&report.adapter, report.my_ip) {
        from = format!(" from this PC ({ip}) on {}", escape(adapter));
    }
    let _ = write!(
        out,
        "<header>\n<h1>Network scan of {}</h1>\n<p>{}{from}. Checked {} addresses on {} ports in {:.1} seconds.</p>\n</header>\n",
        escape(&report.target),
        escape(&when),
        report.addresses_checked,
        report.ports_checked.len(),
        report.seconds
    );

    render_cards(&mut out, report);
    render_findings(&mut out, report);
    if let Some(history) = &report.history {
        render_changes(&mut out, history);
    }
    render_devices(&mut out, report);
    render_glossary(&mut out, report);

    let _ = write!(
        out,
        "<footer>\n<p>A finding is a prompt to check, not proof of an attack. A port missing \
         from this report means nothing answered on it during the scan; it doesn't prove a \
         device is safe.</p>\n<p>To give a device your own name in future reports, run \
         <code>netscan label MAC-ADDRESS \"Name\"</code>, for example \
         <code>netscan label a4:2b:b0:11:22:33 \"Living room TV\"</code>.</p>\n\
         <p>Made by netscan {}, free and open-source software: \
         github.com/willschronce/network-scanner</p>\n</footer>\n\
         </main>\n<script>{SCRIPT}</script>\n</body>\n</html>\n",
        escape(report.version)
    );
    out
}

fn render_cards(out: &mut String, report: &ScanReport) {
    let high = findings::count(&report.findings, Severity::High);
    let medium = findings::count(&report.findings, Severity::Medium);
    let low = findings::count(&report.findings, Severity::Low);
    let verdict = if report.findings.is_empty() {
        "<span class=\"pill ok\">Nothing suspicious</span>".to_string()
    } else {
        let mut pills = Vec::new();
        for (n, class, word) in [
            (high, "high", "high"),
            (medium, "medium", "medium"),
            (low, "low", "low"),
        ] {
            if n > 0 {
                pills.push(format!("<span class=\"pill {class}\">{n} {word}</span>"));
            }
        }
        pills.join(" ")
    };
    let changes = match &report.history {
        Some(h) if h.first_scan => "First scan".to_string(),
        Some(h) => h.new_devices.len().to_string(),
        None => "Off".to_string(),
    };
    let changes_label = match &report.history {
        Some(h) if !h.first_scan => "New since last scan",
        _ => "Memory",
    };
    let _ = write!(
        out,
        "<section class=\"cards\">\n\
         <div class=\"card\"><div class=\"num\">{}</div><div class=\"lbl\">Devices found</div></div>\n\
         <div class=\"card\"><div class=\"num\">{}</div><div class=\"lbl\">Findings</div><div>{verdict}</div></div>\n\
         <div class=\"card\"><div class=\"num\">{changes}</div><div class=\"lbl\">{changes_label}</div></div>\n\
         <div class=\"card\"><div class=\"num\">{}</div><div class=\"lbl\">Router</div></div>\n\
         </section>\n",
        report.devices.len(),
        report.findings.len(),
        report
            .gateway
            .map(|g| g.to_string())
            .unwrap_or_else(|| "unknown".into()),
    );
}

fn render_findings(out: &mut String, report: &ScanReport) {
    let _ = writeln!(out, "<h2>Findings</h2>");
    if report.findings.is_empty() {
        let _ = writeln!(
            out,
            "<div class=\"notice\"><span class=\"pill ok\">All clear</span> Nothing in this scan \
             looks suspicious.</div>"
        );
        return;
    }
    for f in &report.findings {
        let who = report
            .devices
            .iter()
            .find(|d| d.ip == f.ip)
            .map(|d| d.display_name())
            .unwrap_or_default();
        let class = severity_class(f.severity);
        let _ = write!(
            out,
            "<div class=\"finding sev-{class}\">\n<h3><span class=\"pill {class}\">{}</span> {} \
             <span class=\"who\">on {} {}</span></h3>\n<p>{}</p>\n<p class=\"todo\"><strong>What to do:</strong> {}</p>\n</div>\n",
            f.severity.label(),
            escape(&f.title),
            f.ip,
            if who.is_empty() {
                String::new()
            } else {
                format!("({})", escape(&who))
            },
            escape(&f.detail),
            escape(&f.advice)
        );
    }
}

fn render_changes(out: &mut String, history: &Comparison) {
    let _ = writeln!(out, "<h2>Changes since the last scan</h2>");
    if history.first_scan {
        let _ = writeln!(
            out,
            "<div class=\"notice\">This is the first scan of this network, so netscan has \
             remembered its {} devices. Future reports will show what changed.</div>",
            history.remembered
        );
        return;
    }
    let since = history
        .previous_scan
        .map(history::format_time)
        .unwrap_or_else(|| "the last scan".into());
    if !history.anything_changed() {
        let _ = writeln!(
            out,
            "<div class=\"notice\">Nothing changed since {}.</div>",
            escape(&since)
        );
        return;
    }
    let _ = writeln!(
        out,
        "<p class=\"sub\">Compared with the scan on {}.</p>\n<ul class=\"changes\">",
        escape(&since)
    );
    for ip in &history.new_devices {
        let _ = writeln!(
            out,
            "<li><span class=\"pill medium\">New</span> {ip} joined the network.</li>"
        );
    }
    for g in &history.gone {
        let _ = writeln!(
            out,
            "<li><span class=\"pill low\">Gone</span> {} (last at {}) wasn't found this time.</li>",
            escape(&g.label),
            g.last_ip
        );
    }
    for m in &history.moved {
        let _ = writeln!(
            out,
            "<li><span class=\"pill low\">Moved</span> <span class=\"mono\">{}</span> moved from {} to {}.</li>",
            m.mac, m.from, m.to
        );
    }
    for p in &history.opened {
        let known = crate::ports::describe(p.port);
        let _ = writeln!(
            out,
            "<li><span class=\"pill medium\">Opened</span> Port {} ({}) is now open on {}.</li>",
            p.port,
            escape(known.name),
            p.ip
        );
    }
    for p in &history.closed {
        let known = crate::ports::describe(p.port);
        let _ = writeln!(
            out,
            "<li><span class=\"pill ok\">Closed</span> Port {} ({}) is no longer open on {}.</li>",
            p.port,
            escape(known.name),
            p.ip
        );
    }
    let _ = writeln!(out, "</ul>");
}

fn port_chip(p: &OpenPort) -> String {
    let class = if p.concern == Concern::Caution {
        "port caution"
    } else {
        "port"
    };
    format!(
        "<span class=\"{class}\" title=\"{}\">{} {}</span>",
        escape(p.note),
        p.port,
        escape(p.service)
    )
}

fn render_devices(out: &mut String, report: &ScanReport) {
    let _ = write!(
        out,
        "<h2>Devices ({})</h2>\n<input type=\"search\" id=\"search\" placeholder=\"Filter devices\" aria-label=\"Filter devices\">\n\
         <div class=\"tablewrap\"><table id=\"devices\">\n<thead><tr><th></th><th>Device</th><th>Address</th>\
         <th>Maker</th><th>Hardware address</th><th>Open ports</th></tr></thead>\n<tbody>\n",
        report.devices.len()
    );
    for d in &report.devices {
        let mut sub = Vec::new();
        if d.kind != DeviceKind::Unknown && d.nickname.is_none() {
            sub.push(format!("{} (guess)", d.kind.label()));
        }
        if d.nickname.is_some()
            && let Some(name) = &d.name
        {
            sub.push(format!("network name: {}", escape(name)));
        }
        if d.private_mac {
            sub.push("private Wi-Fi address".into());
        }
        let ports = if d.open_ports.is_empty() {
            "<span class=\"sub\">none found</span>".to_string()
        } else {
            d.open_ports
                .iter()
                .map(port_chip)
                .collect::<Vec<_>>()
                .join("")
        };
        let _ = writeln!(
            out,
            "<tr><td class=\"icon\" data-sort=\"{}\">{}</td><td><strong>{}</strong><div class=\"sub\">{}</div></td>\
             <td class=\"mono\" data-sort=\"{}\">{}</td><td>{}</td><td class=\"mono\">{}</td><td>{ports}</td></tr>",
            d.kind.label(),
            d.kind.icon(),
            escape(&d.display_name()),
            sub.join(" · "),
            u32::from(d.ip),
            d.ip,
            escape(d.maker.as_deref().unwrap_or("")),
            d.mac.map(|m| m.to_string()).unwrap_or_default(),
        );
    }
    let _ = writeln!(out, "</tbody>\n</table></div>");
}

fn render_glossary(out: &mut String, report: &ScanReport) {
    let mut seen: BTreeMap<u16, &OpenPort> = BTreeMap::new();
    for p in report.devices.iter().flat_map(|d| &d.open_ports) {
        seen.entry(p.port).or_insert(p);
    }
    if seen.is_empty() {
        return;
    }
    let _ = writeln!(
        out,
        "<h2>What the open ports mean</h2>\n<dl class=\"glossary\">"
    );
    for p in seen.values() {
        let _ = writeln!(
            out,
            "<dt>{} {}</dt><dd>{}</dd>",
            p.port,
            escape(p.service),
            escape(p.note)
        );
    }
    let _ = writeln!(out, "</dl>");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Device;

    #[test]
    fn text_from_the_network_cannot_inject_html() {
        assert_eq!(
            escape("<script>alert('x')</script> & \"q\""),
            "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt; &amp; &quot;q&quot;"
        );
    }

    fn report_with(devices: Vec<Device>) -> ScanReport {
        ScanReport {
            version: "0.0.0-test",
            scanned_at: 1_765_000_000,
            target: "192.168.1.0/24".into(),
            adapter: Some("Wi-Fi".into()),
            my_ip: Some("192.168.1.23".parse().unwrap()),
            gateway: Some("192.168.1.1".parse().unwrap()),
            ports_checked: vec![23, 80],
            addresses_checked: 254,
            seconds: 2.5,
            findings: crate::findings::analyze(&devices),
            history: None,
            devices,
        }
    }

    #[test]
    fn a_hostile_device_name_is_shown_as_text() {
        let mut d = Device::new("192.168.1.66".parse().unwrap());
        d.name = Some("<img src=x onerror=alert(1)>".into());
        let page = render(&report_with(vec![d]));
        assert!(!page.contains("<img src=x"));
        assert!(page.contains("&lt;img src=x onerror=alert(1)&gt;"));
    }

    #[test]
    fn the_page_has_its_sections_and_loads_nothing_external() {
        let mut d = Device::new("192.168.1.50".parse().unwrap());
        let known = crate::ports::describe(23);
        d.open_ports.push(OpenPort {
            port: 23,
            service: known.name,
            note: known.note,
            concern: known.concern,
        });
        let page = render(&report_with(vec![d]));
        assert!(page.starts_with("<!DOCTYPE html>"));
        assert!(page.contains("Network scan of 192.168.1.0/24"));
        assert!(page.contains("Telnet is open (port 23)"));
        assert!(page.contains("<h2>Devices (1)</h2>"));
        assert!(page.contains("What the open ports mean"));
        assert!(page.contains("Content-Security-Policy"));
        assert!(!page.contains("http://") && !page.contains("https://"));
    }

    #[test]
    fn a_clean_network_says_so() {
        let page = render(&report_with(vec![Device::new(
            "192.168.1.9".parse().unwrap(),
        )]));
        assert!(page.contains("Nothing suspicious"));
        assert!(page.contains("All clear"));
    }

    #[test]
    fn changes_are_listed() {
        let mut report = report_with(vec![]);
        report.history = Some(Comparison {
            first_scan: false,
            known_before: 2,
            remembered: 3,
            new_devices: vec!["192.168.1.77".parse().unwrap()],
            previous_scan: Some(1_764_900_000),
            gone: vec![],
            moved: vec![],
            opened: vec![crate::history::PortChange {
                ip: "192.168.1.10".parse().unwrap(),
                port: 3389,
            }],
            closed: vec![],
        });
        let page = render(&report);
        assert!(page.contains("192.168.1.77 joined the network"));
        assert!(page.contains("Port 3389 (RDP) is now open on 192.168.1.10"));
    }
}
