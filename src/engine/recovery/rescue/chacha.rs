//! ChaCha8 文件段解密 / ChaCha8 segment decryption
//!
//! 与常见 ChaCha20（20 轮）不同，本样本使用 ChaCha8（8 轮 / 4 次双轮），
//! 32 字节 key、8 字节 nonce、64 位 counter；单次 `process_bytes` 调用最多处理
//! 5 MiB，末尾不足 64 字节的调用仍消耗整块 keystream，剩余 keystream 丢弃
//!
//! 未加密间隙不推进 counter；分段之间共享同一 counter 延续
//!
//! 业界参考：soimy/c3rb3r-rescue（decrypt_copy.py::chacha8_call）与 Botan ChaCha 向量

/// 单次调用最大处理字节数（5 MiB）
pub const CALL_LIMIT: usize = 5 * 1024 * 1024;

#[inline]
fn quarter_round(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(16);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(12);
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(8);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(7);
}

/// 生成一个 64 字节 ChaCha8 块（4 轮 = 4 次双轮）
fn block(key: &[u8; 32], nonce: &[u8; 8], counter: u64) -> [u8; 64] {
    const SIGMA: [u8; 16] = *b"expand 32-byte k";
    let mut state = [0u32; 16];
    for i in 0..4 {
        state[i] = u32::from_le_bytes([
            SIGMA[i * 4],
            SIGMA[i * 4 + 1],
            SIGMA[i * 4 + 2],
            SIGMA[i * 4 + 3],
        ]);
    }
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes([
            key[i * 4],
            key[i * 4 + 1],
            key[i * 4 + 2],
            key[i * 4 + 3],
        ]);
    }
    state[12] = counter as u32;
    state[13] = (counter >> 32) as u32;
    for i in 0..2 {
        state[14 + i] = u32::from_le_bytes([
            nonce[i * 4],
            nonce[i * 4 + 1],
            nonce[i * 4 + 2],
            nonce[i * 4 + 3],
        ]);
    }
    let initial = state;
    let mut x = state;
    for _ in 0..4 {
        quarter_round(&mut x, 0, 4, 8, 12);
        quarter_round(&mut x, 1, 5, 9, 13);
        quarter_round(&mut x, 2, 6, 10, 14);
        quarter_round(&mut x, 3, 7, 11, 15);
        quarter_round(&mut x, 0, 5, 10, 15);
        quarter_round(&mut x, 1, 6, 11, 12);
        quarter_round(&mut x, 2, 7, 8, 13);
        quarter_round(&mut x, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..i * 4 + 4].copy_from_slice(&x[i].wrapping_add(initial[i]).to_le_bytes());
    }
    out
}

/// 单次加密调用语义：长度不得超过 5 MiB，返回密文/明文与推进后的 counter
///
/// 即使最后一块不足 64 字节，counter 仍按整块推进（剩余 keystream 丢弃）
pub fn xor_call(
    data: &[u8],
    key: &[u8; 32],
    nonce: &[u8; 8],
    counter: u64,
) -> Result<(Vec<u8>, u64), String> {
    if data.len() > CALL_LIMIT {
        return Err(format!(
            "单次 ChaCha8 调用超过 {} 字节上限",
            CALL_LIMIT
        ));
    }
    let count = (data.len() + 63) / 64;
    if count == 0 {
        return Ok((Vec::new(), counter));
    }
    let end = counter
        .checked_add(count as u64)
        .ok_or_else(|| "ChaCha8 counter 超出 64 位范围".to_string())?;
    let mut out = vec![0u8; data.len()];
    let mut offset = 0usize;
    for i in 0..count {
        let ks = block(key, nonce, counter + i as u64);
        let n = (data.len() - offset).min(64);
        for j in 0..n {
            out[offset + j] = data[offset + j] ^ ks[j];
        }
        offset += n;
    }
    Ok((out, end))
}

/// 连续加密 / 解密多块（每块内部再按 5 MiB 调用上限切分）
///
/// 返回结果与推进后的 counter；未加密间隙不推进 counter（由调用方跳过）
pub fn xor_stream(
    data: &[u8],
    key: &[u8; 32],
    nonce: &[u8; 8],
    counter: u64,
) -> Result<(Vec<u8>, u64), String> {
    let mut out = Vec::with_capacity(data.len());
    let mut ctr = counter;
    for chunk in data.chunks(CALL_LIMIT) {
        let (part, next) = xor_call(chunk, key, nonce, ctr)?;
        out.extend_from_slice(&part);
        ctr = next;
    }
    Ok((out, ctr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn matches_reference_vector() {
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 8];
        for i in 0..32 {
            key[i] = i as u8;
        }
        for i in 0..8 {
            nonce[i] = (i + 8) as u8;
        }
        let data = b"Hello C3RB3R rescue!";
        let (out, ctr) = xor_call(data, &key, &nonce, 0).unwrap();
        assert_eq!(hex(&out), "d9701a9dd50459d2f00109da7689b38de7184990");
        assert_eq!(ctr, 1);
    }

    #[test]
    fn matches_multi_block_vector_with_tail_discard() {
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 8];
        for i in 0..32 {
            key[i] = i as u8;
        }
        for i in 0..8 {
            nonce[i] = (i + 8) as u8;
        }
        let data: Vec<u8> = (0..200u32).map(|i| i as u8).collect();
        let (out, ctr) = xor_call(&data, &key, &nonce, 5).unwrap();
        let digest = Sha256::digest(&out);
        assert_eq!(
            hex(&digest),
            "21afa8e2a09a21002f37cb0f2d320bce49fd728693074e39a415c6a07880d922"
        );
        // 200 字节 = 4 块（256 字节 keystream），尾部 56 字节丢弃，counter 推进 4
        assert_eq!(ctr, 9);
    }

    #[test]
    fn each_call_advances_counter_even_for_short_tail() {
        let key = [7u8; 32];
        let nonce = [9u8; 8];
        let (one, c1) = xor_call(&[1u8], &key, &nonce, 0).unwrap();
        let (two, c2) = xor_call(&[2u8], &key, &nonce, c1).unwrap();
        assert_eq!(c1, 1);
        assert_eq!(c2, 2);
        let (both, _) = xor_call(&[1u8, 2u8], &key, &nonce, 0).unwrap();
        // 分两次调用会丢弃首个块的剩余 keystream，与一次调用两字节结果不同
        assert_ne!(vec![one[0], two[0]], both);
    }

    #[test]
    fn empty_and_oversized_calls() {
        let key = [0u8; 32];
        let nonce = [0u8; 8];
        let (out, ctr) = xor_call(&[], &key, &nonce, 7).unwrap();
        assert!(out.is_empty());
        assert_eq!(ctr, 7);
        let big = vec![0u8; CALL_LIMIT + 1];
        assert!(xor_call(&big, &key, &nonce, 0).is_err());
        assert!(xor_call(&[1u8], &key, &nonce, u64::MAX).is_err());
    }
}
