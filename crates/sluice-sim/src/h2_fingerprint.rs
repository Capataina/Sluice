/// RFC 9113 HTTP/2 client connection preface (`24` bytes).
const H2_CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Parsed wire-level Akamai-style HTTP/2 initial connection fingerprint:
/// `<SETTINGS id:val;...>|<WINDOW_UPDATE increment>`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2Fingerprint {
    pub settings: Vec<(u16, u32)>,
    pub window_update: u32,
    pub fingerprint: String,
}

/// Incremental parse result so TCP/TLS read-boundary splits never emit synthetic
/// empty fingerprints (`|00`) and cause false HTTP/2 drift violations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum H2ParseStatus {
    Complete(H2Fingerprint),
    Incomplete,
    NotH2,
}

/// Incrementally parses the decrypted initial HTTP/2 client preface + `SETTINGS` +
/// optional `WINDOW_UPDATE` preamble sent immediately after ALPN `h2` negotiation.
///
/// Requires a complete initial non-ACK `SETTINGS` frame AND either a subsequent frame
/// (`WINDOW_UPDATE`, `HEADERS`, `PRIORITY`, etc.) or finished preamble boundary before
/// returning `Complete`, returning `Incomplete` if a read split occurs mid-preface or mid-frame.
pub fn parse_h2_client_fingerprint_incremental(buf: &[u8]) -> H2ParseStatus {
    if buf.is_empty() {
        return H2ParseStatus::Incomplete;
    }
    if buf.len() < H2_CLIENT_PREFACE.len() {
        if H2_CLIENT_PREFACE.starts_with(buf) {
            return H2ParseStatus::Incomplete;
        }
        return H2ParseStatus::NotH2;
    }
    if !buf.starts_with(H2_CLIENT_PREFACE) {
        return H2ParseStatus::NotH2;
    }

    let mut pos = H2_CLIENT_PREFACE.len();
    let mut settings: Option<Vec<(u16, u32)>> = None;
    let mut window_update: u32 = 0;
    let mut saw_post_settings_boundary = false;

    while pos < buf.len() {
        if pos + 9 > buf.len() {
            return H2ParseStatus::Incomplete;
        }
        let length =
            ((buf[pos] as usize) << 16) | ((buf[pos + 1] as usize) << 8) | (buf[pos + 2] as usize);
        let frame_type = buf[pos + 3];
        let flags = buf[pos + 4];
        let stream_id =
            u32::from_be_bytes([buf[pos + 5], buf[pos + 6], buf[pos + 7], buf[pos + 8]])
                & 0x7fff_ffff;
        pos += 9;

        if pos + length > buf.len() {
            return H2ParseStatus::Incomplete;
        }
        let payload = &buf[pos..pos + length];
        pos += length;

        match frame_type {
            // SETTINGS (0x04), ignore ACK frames (flags & 0x01 != 0)
            0x04 if (flags & 0x01) == 0 => {
                if settings.is_none() {
                    let mut pairs = Vec::with_capacity(payload.len() / 6);
                    let mut i = 0;
                    while i + 6 <= payload.len() {
                        let id = u16::from_be_bytes([payload[i], payload[i + 1]]);
                        let val = u32::from_be_bytes([
                            payload[i + 2],
                            payload[i + 3],
                            payload[i + 4],
                            payload[i + 5],
                        ]);
                        pairs.push((id, val));
                        i += 6;
                    }
                    settings = Some(pairs);
                }
            }
            // WINDOW_UPDATE (0x08) on connection stream 0
            0x08 if stream_id == 0 && payload.len() == 4 => {
                let inc = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                    & 0x7fff_ffff;
                if window_update == 0 {
                    window_update = inc;
                }
                if settings.is_some() {
                    saw_post_settings_boundary = true;
                }
            }
            // HEADERS (0x01) or PRIORITY (0x02): initial connection preamble finished
            0x01 | 0x02 => {
                if settings.is_some() {
                    saw_post_settings_boundary = true;
                }
                break;
            }
            _ => {}
        }
    }

    let Some(settings_pairs) = settings else {
        return H2ParseStatus::Incomplete;
    };
    if !saw_post_settings_boundary {
        return H2ParseStatus::Incomplete;
    }

    let settings_str = settings_pairs
        .iter()
        .map(|(id, val)| format!("{id}:{val}"))
        .collect::<Vec<_>>()
        .join(";");
    let wu_str = if window_update > 0 {
        window_update.to_string()
    } else {
        "00".to_string()
    };
    let fingerprint = format!("{settings_str}|{wu_str}");

    H2ParseStatus::Complete(H2Fingerprint {
        settings: settings_pairs,
        window_update,
        fingerprint,
    })
}

pub fn parse_h2_client_fingerprint(buf: &[u8]) -> Option<H2Fingerprint> {
    match parse_h2_client_fingerprint_incremental(buf) {
        H2ParseStatus::Complete(fp) => Some(fp),
        H2ParseStatus::Incomplete | H2ParseStatus::NotH2 => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_chrome_preamble() -> Vec<u8> {
        let mut wire = Vec::new();
        wire.extend_from_slice(H2_CLIENT_PREFACE);

        // SETTINGS frame with 3 pairs (18 bytes)
        wire.extend_from_slice(&[0x00, 0x00, 0x12, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00]);
        wire.extend_from_slice(&1u16.to_be_bytes());
        wire.extend_from_slice(&65536u32.to_be_bytes());
        wire.extend_from_slice(&2u16.to_be_bytes());
        wire.extend_from_slice(&0u32.to_be_bytes());
        wire.extend_from_slice(&4u16.to_be_bytes());
        wire.extend_from_slice(&6291456u32.to_be_bytes());

        // WINDOW_UPDATE frame on stream 0 (4 bytes)
        wire.extend_from_slice(&[0x00, 0x00, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00]);
        wire.extend_from_slice(&15663105u32.to_be_bytes());
        wire
    }

    #[test]
    fn parses_chrome_style_h2_settings_and_window_update() {
        let wire = sample_chrome_preamble();
        let parsed = parse_h2_client_fingerprint(&wire).expect("valid H2 preamble");
        assert_eq!(parsed.settings, vec![(1, 65536), (2, 0), (4, 6291456)]);
        assert_eq!(parsed.window_update, 15663105);
        assert_eq!(parsed.fingerprint, "1:65536;2:0;4:6291456|15663105");
    }

    #[test]
    fn split_read_boundaries_stay_incomplete_until_full_preamble_arrives() {
        let wire = sample_chrome_preamble();
        // Every prefix strictly shorter than the complete SETTINGS + WINDOW_UPDATE frame
        // must report Incomplete (never a bogus `|00` fingerprint).
        for split in 1..wire.len() {
            assert_eq!(
                parse_h2_client_fingerprint_incremental(&wire[..split]),
                H2ParseStatus::Incomplete,
                "split at byte {split} must be Incomplete"
            );
        }
        // Reassembling across arbitrary split points produces the exact same fingerprint.
        for split in [10, 24, 33, 51] {
            let mut acc = wire[..split].to_vec();
            assert_eq!(
                parse_h2_client_fingerprint_incremental(&acc),
                H2ParseStatus::Incomplete
            );
            acc.extend_from_slice(&wire[split..]);
            assert_eq!(
                parse_h2_client_fingerprint(&acc).unwrap().fingerprint,
                "1:65536;2:0;4:6291456|15663105"
            );
        }
    }

    #[test]
    fn returns_not_h2_for_http1_request() {
        assert_eq!(
            parse_h2_client_fingerprint_incremental(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
            H2ParseStatus::NotH2
        );
    }
}
