//! Exact decrypted stream transfer through caller-owned readinto callbacks.
//! No raw TLS FD access, HTTP parsing, identity, retry or TLS configuration.
use std::ffi::c_void;
type Read = extern "C" fn(*mut u8, usize, *mut c_void) -> isize;
type Sink = extern "C" fn(*const u8, usize, *mut c_void) -> bool;
const CHUNK: usize = 65536;
const UNKNOWN: u64 = u64::MAX;

/// Read one canonical framing unit. An exact length is supplied by the
/// existing HTTP parser; UNKNOWN means that parser owns the EOF boundary
/// (including chunked decoding). No bytes past an exact length are read.
/// Safety: callbacks and context remain valid for the duration of this call.
#[no_mangle]
pub extern "C" fn drlink_framed_read_v1(
    length: u64,
    read: Option<Read>,
    sink: Option<Sink>,
    context: *mut c_void,
) -> i32 {
    let (Some(read), Some(sink)) = (read, sink) else {
        return -1;
    };
    let mut buf = vec![0u8; CHUNK];
    let mut remaining = length;
    loop {
        if remaining == 0 {
            return 0;
        }
        let want = if length == UNKNOWN {
            CHUNK
        } else {
            remaining.min(CHUNK as u64) as usize
        };
        let got = read(buf.as_mut_ptr(), want, context);
        if got < 0 || got as usize > want {
            return -1;
        }
        if got == 0 {
            return if length == UNKNOWN { 0 } else { -2 };
        }
        if !sink(buf.as_ptr(), got as usize, context) {
            return -1;
        }
        if length != UNKNOWN {
            remaining -= got as u64;
        }
    }
}

type Write = extern "C" fn(*const u8, usize, *mut c_void) -> isize;

/// Transfer an already-framed immutable payload to a caller-owned TLS
/// writer. Stop on the first error or zero progress, never rewind.
/// Safety: data is readable for len bytes and callback/context are valid.
#[no_mangle]
pub unsafe extern "C" fn drlink_framed_write_v1(
    data: *const u8,
    len: usize,
    write: Option<Write>,
    context: *mut c_void,
) -> i32 {
    let Some(write) = write else {
        return -1;
    };
    if len == 0 {
        return 0;
    }
    if data.is_null() || len > isize::MAX as usize {
        return -1;
    }
    let mut done = 0;
    while done < len {
        let want = (len - done).min(CHUNK);
        let n = write(data.add(done), want, context);
        if n <= 0 || n as usize > want {
            return -1;
        }
        done += n as usize;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixture {
        source: Vec<u8>,
        pos: usize,
        out: Vec<u8>,
        max: usize,
    }
    extern "C" fn read(dst: *mut u8, n: usize, ctx: *mut c_void) -> isize {
        let f = unsafe { &mut *ctx.cast::<Fixture>() };
        let n = n.min(f.max).min(f.source.len() - f.pos);
        unsafe { std::ptr::copy_nonoverlapping(f.source.as_ptr().add(f.pos), dst, n) };
        f.pos += n;
        n as isize
    }
    extern "C" fn sink(src: *const u8, n: usize, ctx: *mut c_void) -> bool {
        let f = unsafe { &mut *ctx.cast::<Fixture>() };
        f.out
            .extend_from_slice(unsafe { std::slice::from_raw_parts(src, n) });
        true
    }
    extern "C" fn write(src: *const u8, n: usize, ctx: *mut c_void) -> isize {
        let f = unsafe { &mut *ctx.cast::<Fixture>() };
        let n = n.min(f.max.saturating_sub(f.out.len())).min(2);
        if n == 0 {
            return -1;
        }
        f.out
            .extend_from_slice(unsafe { std::slice::from_raw_parts(src, n) });
        n as isize
    }
    #[test]
    fn partial_write_advances_and_failure_never_rewinds() {
        let mut f = Fixture {
            source: vec![],
            pos: 0,
            out: vec![],
            max: 3,
        };
        let ctx = (&mut f as *mut Fixture).cast();
        let input = b"hello";
        assert_eq!(
            unsafe { drlink_framed_write_v1(input.as_ptr(), input.len(), Some(write), ctx) },
            -1
        );
        assert_eq!(f.out, b"hel");
        f.out.clear();
        f.max = 5;
        assert_eq!(
            unsafe { drlink_framed_write_v1(input.as_ptr(), input.len(), Some(write), ctx) },
            0
        );
        assert_eq!(f.out, input);
    }
    #[test]
    fn exact_boundary_and_truncation() {
        let mut f = Fixture {
            source: b"helloNEXT".to_vec(),
            pos: 0,
            out: vec![],
            max: 2,
        };
        let ctx = (&mut f as *mut Fixture).cast();
        assert_eq!(drlink_framed_read_v1(5, Some(read), Some(sink), ctx), 0);
        assert_eq!(f.out, b"hello");
        assert_eq!(f.pos, 5);
        assert_eq!(drlink_framed_read_v1(5, Some(read), Some(sink), ctx), -2);
        assert_eq!(f.out, b"helloNEXT");
    }
    #[test]
    fn parser_owned_eof_and_zero_length() {
        let mut f = Fixture {
            source: vec![7; CHUNK + 3],
            pos: 0,
            out: vec![],
            max: CHUNK,
        };
        let ctx = (&mut f as *mut Fixture).cast();
        assert_eq!(drlink_framed_read_v1(0, Some(read), Some(sink), ctx), 0);
        assert_eq!(f.pos, 0);
        assert_eq!(
            drlink_framed_read_v1(UNKNOWN, Some(read), Some(sink), ctx),
            0
        );
        assert_eq!(f.out, f.source);
    }
}
