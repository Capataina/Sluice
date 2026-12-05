use sha2::{Digest, Sha256};

/// Parsed fields from a raw TLS ClientHello record used to compute a FoxIO JA4 fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloSummary {
    pub tls_version: u16,
    pub sni_present: bool,
    pub sni: Option<String>,
    pub alpn_first: Option<String>,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
    pub ja4: String,
}

fn is_grease(val: u16) -> bool {
    let hi = (val >> 8) as u8;
    let lo = (val & 0xff) as u8;
    hi == lo && (lo & 0x0f) == 0x0a
}

fn format_tls_ver(ver: u16) -> &'static str {
    match ver {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        _ => "00",
    }
}

fn sha256_prefix12(input: &str) -> String {
    if input.is_empty() {
        return "000000000000".to_string();
    }
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(12);
    for byte in digest.iter().take(6) {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Parses a TLS ClientHello directly from the initial TCP bytes of a connection and
/// computes its deterministic JA4 fingerprint (`t13d1516h2_..._...`).
pub fn parse_client_hello_ja4(buf: &[u8]) -> Option<ClientHelloSummary> {
    // TLS record header: type(1)=0x16, version(2), length(2)
    if buf.len() < 5 || buf[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let rec_end = (5 + rec_len).min(buf.len());
    let hs = &buf[5..rec_end];

    // Handshake header: type(1)=0x01 (ClientHello), length(3)
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let body_end = (4 + hs_len).min(hs.len());
    let body = &hs[4..body_end];

    // Legacy version (2) + Random (32) + SessionID len (1)
    if body.len() < 35 {
        return None;
    }
    let mut pos = 0usize;
    let mut negotiated_ver = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 2 + 32;

    let sid_len = body[pos] as usize;
    pos += 1;
    if pos + sid_len + 2 > body.len() {
        return None;
    }
    pos += sid_len;

    // Cipher suites
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + cs_len + 1 > body.len() {
        return None;
    }
    let mut cipher_suites = Vec::new();
    for chunk in body[pos..pos + cs_len].chunks_exact(2) {
        let cs = u16::from_be_bytes([chunk[0], chunk[1]]);
        if !is_grease(cs) {
            cipher_suites.push(cs);
        }
    }
    pos += cs_len;

    // Compression methods
    let comp_len = body[pos] as usize;
    pos += 1 + comp_len;
    if pos > body.len() {
        return None;
    }

    let mut extensions = Vec::new();
    let mut sni: Option<String> = None;
    let mut alpn_first: Option<String> = None;
    let mut signature_algorithms = Vec::new();

    if pos + 2 <= body.len() {
        let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let ext_end = (pos + ext_total).min(body.len());

        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > ext_end {
                break;
            }
            let ext_data = &body[pos..pos + ext_len];
            pos += ext_len;

            if !is_grease(ext_type) {
                extensions.push(ext_type);
            }

            match ext_type {
                // server_name (SNI)
                0x0000 if ext_data.len() >= 5 => {
                    let name_type = ext_data[2];
                    let name_len = u16::from_be_bytes([ext_data[3], ext_data[4]]) as usize;
                    if name_type == 0
                        && 5 + name_len <= ext_data.len()
                        && let Ok(host) = std::str::from_utf8(&ext_data[5..5 + name_len])
                    {
                        sni = Some(host.to_string());
                    }
                }
                // signature_algorithms
                0x000d if ext_data.len() >= 2 => {
                    let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                    let end = (2 + list_len).min(ext_data.len());
                    for pair in ext_data[2..end].chunks_exact(2) {
                        let sig = u16::from_be_bytes([pair[0], pair[1]]);
                        if !is_grease(sig) {
                            signature_algorithms.push(sig);
                        }
                    }
                }
                // application_layer_protocol_negotiation (ALPN)
                0x0010 if ext_data.len() >= 3 => {
                    let proto_len = ext_data[2] as usize;
                    if 3 + proto_len <= ext_data.len()
                        && let Ok(proto) = std::str::from_utf8(&ext_data[3..3 + proto_len])
                    {
                        alpn_first = Some(proto.to_string());
                    }
                }
                // supported_versions
                0x002b if !ext_data.is_empty() => {
                    let list_len = ext_data[0] as usize;
                    let end = (1 + list_len).min(ext_data.len());
                    let mut best = 0u16;
                    for pair in ext_data[1..end].chunks_exact(2) {
                        let v = u16::from_be_bytes([pair[0], pair[1]]);
                        if !is_grease(v) && v > best {
                            best = v;
                        }
                    }
                    if best > 0 {
                        negotiated_ver = best;
                    }
                }
                _ => {}
            }
        }
    }

    let sni_present = sni
        .as_deref()
        .map(|s| s.parse::<std::net::IpAddr>().is_err())
        .unwrap_or(false);

    let alpn_code = match alpn_first.as_deref() {
        Some(a) if !a.is_empty() => {
            let bytes = a.as_bytes();
            let first = bytes[0] as char;
            let last = bytes[bytes.len() - 1] as char;
            if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
                format!("{first}{last}")
            } else {
                format!("{:02x}", bytes[0])
            }
        }
        _ => "00".to_string(),
    };

    let cipher_cnt = cipher_suites.len().min(99);
    let ext_cnt = extensions.len().min(99);

    let mut sorted_ciphers = cipher_suites.clone();
    sorted_ciphers.sort_unstable();
    let cipher_str = sorted_ciphers
        .iter()
        .map(|c| format!("{c:04x}"))
        .collect::<Vec<_>>()
        .join(",");

    let mut sorted_exts: Vec<u16> = extensions
        .iter()
        .copied()
        .filter(|e| *e != 0x0000 && *e != 0x0010)
        .collect();
    sorted_exts.sort_unstable();
    let ext_str = sorted_exts
        .iter()
        .map(|e| format!("{e:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let sig_str = signature_algorithms
        .iter()
        .map(|s| format!("{s:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let ext_sig_input = if sig_str.is_empty() {
        ext_str
    } else {
        format!("{ext_str}_{sig_str}")
    };

    let ja4 = format!(
        "t{}{}{:02}{:02}{}_{}_{}",
        format_tls_ver(negotiated_ver),
        if sni_present { 'd' } else { 'i' },
        cipher_cnt,
        ext_cnt,
        alpn_code,
        sha256_prefix12(&cipher_str),
        sha256_prefix12(&ext_sig_input),
    );

    Some(ClientHelloSummary {
        tls_version: negotiated_ver,
        sni_present,
        sni,
        alpn_first,
        cipher_suites,
        extensions,
        signature_algorithms,
        ja4,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_client_hello(ciphers: &[u16], alpn: &str, sni_host: &str) -> Vec<u8> {
        let mut exts = Vec::new();
        // SNI extension (0x0000)
        let host_bytes = sni_host.as_bytes();
        let sni_list_len = (1 + 2 + host_bytes.len()) as u16;
        let sni_ext_len = 2 + sni_list_len;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&sni_ext_len.to_be_bytes());
        exts.extend_from_slice(&sni_list_len.to_be_bytes());
        exts.push(0);
        exts.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        exts.extend_from_slice(host_bytes);

        // ALPN extension (0x0010)
        let alpn_bytes = alpn.as_bytes();
        let alpn_list_len = (1 + alpn_bytes.len()) as u16;
        let alpn_ext_len = 2 + alpn_list_len;
        exts.extend_from_slice(&0x0010u16.to_be_bytes());
        exts.extend_from_slice(&alpn_ext_len.to_be_bytes());
        exts.extend_from_slice(&alpn_list_len.to_be_bytes());
        exts.push(alpn_bytes.len() as u8);
        exts.extend_from_slice(alpn_bytes);

        // supported_versions extension (0x002b) -> TLS 1.3 + TLS 1.2
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&5u16.to_be_bytes());
        exts.push(4);
        exts.extend_from_slice(&0x0304u16.to_be_bytes());
        exts.extend_from_slice(&0x0303u16.to_be_bytes());

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy TLS 1.2
        body.extend_from_slice(&[0x11; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
        for c in ciphers {
            body.extend_from_slice(&c.to_be_bytes());
        }
        body.push(1);
        body.push(0); // null compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01);
        let len = body.len();
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.push(0x16);
        rec.extend_from_slice(&0x0301u16.to_be_bytes());
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn computes_distinct_deterministic_ja4_hashes() {
        let chrome = build_synthetic_client_hello(
            &[0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b],
            "h2",
            "origin-01.sluice.test",
        );
        let firefox = build_synthetic_client_hello(
            &[0x1301, 0x1303, 0x1302, 0xc02f],
            "h2",
            "origin-01.sluice.test",
        );

        let c1 = parse_client_hello_ja4(&chrome).expect("valid chrome hello");
        let c2 = parse_client_hello_ja4(&chrome).expect("deterministic");
        let f1 = parse_client_hello_ja4(&firefox).expect("valid firefox hello");

        assert_eq!(c1.ja4, c2.ja4);
        assert_ne!(c1.ja4, f1.ja4);
        assert!(c1.ja4.starts_with("t13d0403h2_"));
        assert!(f1.ja4.starts_with("t13d0403h2_"));
    }
}
