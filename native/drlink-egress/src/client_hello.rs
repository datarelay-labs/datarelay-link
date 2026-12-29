//! Bounded TLS ClientHello framing, not TLS termination or hostname policy.
//! Return exactly the legacy parser's status/error vocabulary.
const INCOMPLETE: i32 = 0;
const NO_SNI: i32 = 1;
const SNI: i32 = 2;
const MAX: usize = 16384;
type Parse<'a> = Result<Option<&'a [u8]>, i32>;

fn u16_at(b: &[u8], i: usize) -> usize {
    u16::from_be_bytes([b[i], b[i + 1]]) as usize
}
fn body(b: &[u8], ech: bool) -> Parse<'_> {
    if b.len() < 34 {
        return Err(-5);
    }
    let mut i = 34;
    if i >= b.len() {
        return Err(-6);
    }
    i += 1 + b[i] as usize;
    if i + 2 > b.len() {
        return Err(-6);
    }
    i += 2 + u16_at(b, i);
    if i >= b.len() {
        return Err(-6);
    }
    i += 1 + b[i] as usize;
    if i == b.len() {
        return Ok(None);
    }
    if i + 2 > b.len() {
        return Err(-7);
    }
    let end = i + 2 + u16_at(b, i);
    i += 2;
    if end > b.len() {
        return Err(-7);
    }
    let mut sni = None;
    while i + 4 <= end {
        let typ = u16_at(b, i);
        let size = u16_at(b, i + 2);
        i += 4;
        if i + size > end {
            return Err(-8);
        }
        let ext = &b[i..i + size];
        i += size;
        if typ == 0xfe0d && !ech {
            return Err(-9);
        }
        if typ != 0 {
            continue;
        }
        if sni.is_some() {
            return Err(-10);
        }
        if ext.len() < 2 {
            return Err(-11);
        }
        if u16_at(ext, 0) + 2 != ext.len() {
            return Err(-12);
        }
        let mut p = 2;
        while p < ext.len() {
            if p + 3 > ext.len() {
                return Err(-13);
            }
            let t = ext[p];
            let n = u16_at(ext, p + 1);
            p += 3;
            if p + n > ext.len() {
                return Err(-14);
            }
            if t == 0 {
                if sni.is_some() {
                    return Err(-15);
                }
                let name = &ext[p..p + n];
                if !name.is_ascii() {
                    return Err(-16);
                }
                sni = Some(name);
            }
            p += n;
        }
    }
    if i != end {
        return Err(-17);
    }
    Ok(sni)
}

/// The name a visitor asks for. Encrypted ClientHello is accepted here because
/// current browsers always send its extension; only the outer name routes.
#[derive(Debug, PartialEq, Eq)]
pub enum ServerName {
    Incomplete,
    Name(String),
    Absent,
    Invalid,
}

pub fn server_name(buf: &[u8]) -> ServerName {
    let mut out = [0u8; 258];
    match parse(buf, &mut out, true) {
        INCOMPLETE => ServerName::Incomplete,
        NO_SNI => ServerName::Absent,
        SNI => {
            let n = u16_at(&out, 0);
            match std::str::from_utf8(&out[2..2 + n]) {
                Ok(name) => ServerName::Name(name.to_ascii_lowercase()),
                Err(_) => ServerName::Invalid,
            }
        }
        _ => ServerName::Invalid,
    }
}

fn parse(buf: &[u8], out: &mut [u8], ech: bool) -> i32 {
    // A single complete record needs no handshake copy. Multi-record
    // messages are assembled once per parse under the existing cap.
    let mut pos = 0;
    let mut handshake = Vec::new();
    loop {
        if pos == buf.len() {
            return INCOMPLETE;
        }
        if buf[pos] != 0x16 {
            return -1;
        }
        if buf.len() - pos < 5 {
            return INCOMPLETE;
        }
        let len = u16_at(buf, pos + 3);
        if len > MAX {
            return -2;
        }
        if buf.len() - pos - 5 < len {
            return INCOMPLETE;
        }
        let part = &buf[pos + 5..pos + 5 + len];
        pos += 5 + len;
        let h = if handshake.is_empty() && part.len() >= 4 {
            part
        } else {
            handshake.extend_from_slice(part);
            &handshake[..]
        };
        if h.len() < 4 {
            continue;
        }
        if h[0] != 1 {
            return -3;
        }
        let size = 4 + ((h[1] as usize) << 16) + ((h[2] as usize) << 8) + h[3] as usize;
        if h.len() < size {
            if handshake.is_empty() {
                handshake.extend_from_slice(part);
            }
            continue;
        }
        if h.len() > size {
            return -4;
        }
        return match body(&h[4..], ech) {
            Err(code) => code,
            Ok(None) => NO_SNI,
            Ok(Some(name)) => {
                if name.len() > out.len().saturating_sub(2) {
                    return -18;
                }
                out[..2].copy_from_slice(&(name.len() as u16).to_be_bytes());
                out[2..2 + name.len()].copy_from_slice(name);
                SNI
            }
        };
    }
}

/// Safety: buf and out are valid for the supplied lengths and nonoverlapping.
/// Does not read a socket or modify the original bytes.
#[no_mangle]
pub unsafe extern "C" fn drlink_parse_client_hello_v1(
    buf: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    if buf.is_null() || out.is_null() || len > 65536 || cap < 2 || cap > 65538 {
        return -18;
    }
    // The legacy HTTP header read can carry an initial prefix above 16KiB.
    // Preserve the parser result for that prefix; the caller enforces the
    // existing MAX_CLIENT_HELLO limit on incomplete inputs.
    parse(
        std::slice::from_raw_parts(buf, len),
        std::slice::from_raw_parts_mut(out, cap),
        false,
    )
}
