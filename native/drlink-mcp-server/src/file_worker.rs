//! Private one-shot worker. The Python parent selects the OS account,
//! authorizes the canonical operand and supervises the child. This worker
//! has no listener, grant interpretation, account switch or command runner.
use crate::file_ops::{self, MAX_BYTES, MAX_PATH};
use std::io::{self, Read, Write};

const MAGIC: &[u8; 4] = b"DRF1";
const HEAD: usize = 13;

pub fn run() -> i32 {
    let mut request = Vec::new();
    if io::stdin()
        .take((HEAD + MAX_PATH + MAX_BYTES + 1) as u64)
        .read_to_end(&mut request)
        .is_err()
        || request.len() < HEAD
        || &request[..4] != MAGIC
    {
        return 2;
    }
    let op = request[4];
    let path_len = u32::from_be_bytes(request[5..9].try_into().unwrap()) as usize;
    let data_len = u32::from_be_bytes(request[9..13].try_into().unwrap()) as usize;
    if path_len == 0
        || path_len > MAX_PATH
        || data_len > MAX_BYTES
        || request.len() != HEAD + path_len + data_len
    {
        return 2;
    }
    let result = file_ops::operate(
        op,
        &request[HEAD..HEAD + path_len],
        &request[HEAD + path_len..],
    );
    let (status, truncated, data) = match result {
        Ok(out) => (0, u8::from(out.truncated), out.data),
        Err(code) => (code, 0, Vec::new()),
    };
    let mut out = io::stdout().lock();
    if out
        .write_all(MAGIC)
        .and_then(|_| out.write_all(&status.to_be_bytes()))
        .and_then(|_| out.write_all(&[truncated]))
        .and_then(|_| out.write_all(&data))
        .and_then(|_| out.flush())
        .is_err()
    {
        return 1;
    }
    0
}
