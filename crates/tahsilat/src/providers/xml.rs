//! XML helpers shared by the bank gateways that speak XML.

use std::collections::HashMap;

use crate::error::{Error, Result};

pub(crate) fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

/// Decodes a CC5Response body: UTF-8 if valid, otherwise ISO-8859-9 (Turkish Latin-5).
pub(crate) fn decode_body(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => bytes
            .iter()
            .map(|&b| match b {
                0xD0 => 'Ğ',
                0xDD => 'İ',
                0xDE => 'Ş',
                0xF0 => 'ğ',
                0xFD => 'ı',
                0xFE => 'ş',
                other => char::from(other),
            })
            .collect(),
    }
}

/// Flattens an XML document into `path → text`, e.g. `Extra/TRXDATE`.
/// The root element is left out of the path.
pub(crate) fn parse_xml(xml: &str) -> Result<HashMap<String, String>> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut stack: Vec<String> = Vec::new();
    let mut out = HashMap::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => stack.push(String::from_utf8_lossy(e.name().as_ref()).into_owned()),
            Ok(Event::End(_)) => {
                stack.pop();
            }
            Ok(Event::Text(t)) => {
                if stack.len() > 1 {
                    let text = t.unescape().map_err(|e| Error::Protocol(format!("bad XML text: {e}")))?.into_owned();
                    out.insert(stack[1..].join("/"), text);
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(e) => return Err(Error::Protocol(format!("bad XML from bank: {e}"))),
        }
    }
    Ok(out)
}

/// Encodes text as ISO-8859-9 (Turkish Latin-5) for banks that declare it.
/// Characters outside Latin-5 become `?`.
#[allow(dead_code)] // used by the gateways that send Latin-5 bodies
pub(crate) fn encode_latin5(s: &str) -> Vec<u8> {
    s.chars()
        .map(|c| match c {
            'Ğ' => 0xD0,
            'İ' => 0xDD,
            'Ş' => 0xDE,
            'ğ' => 0xF0,
            'ı' => 0xFD,
            'ş' => 0xFE,
            c if (c as u32) < 0x100 && !matches!(c as u32, 0xD0 | 0xDD | 0xDE | 0xF0 | 0xFD | 0xFE) => c as u8,
            _ => b'?',
        })
        .collect()
}

/// `<name>value</name>` with the value escaped.
pub(crate) fn tag(name: &str, value: &str) -> String {
    format!("<{name}>{}</{name}>", xml_escape(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latin5_round_trip() {
        let text = "Ağaç İşçi ÇÖÜ şığ";
        assert_eq!(decode_body(&encode_latin5(text)), text);
    }

    #[test]
    fn flattens_nested_xml() {
        let m = parse_xml("<R><A>1</A><B><C>x &amp; y</C></B></R>").unwrap();
        assert_eq!(m["A"], "1");
        assert_eq!(m["B/C"], "x & y");
    }
}
