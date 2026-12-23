//! Systematic erasure code over GF(256) (Reed-Solomon-style) for ATP FEC
//! blocks.
//!
//! Encoding uses a Cauchy matrix: any `k` of the `k + r` shards suffice to
//! reconstruct the original `k` data shards. Decoding solves for missing data
//! shards via Gaussian elimination on the erasure matrix and the available
//! parity shards.
//!
//! Parameters: `k >= 1`, `r >= 1`, `k + r <= 255` (so all evaluation points fit
//! in GF(256)).

use std::sync::OnceLock;

use crate::error::{Error, Result};

struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
}

fn tables() -> &'static GfTables {
    static TABLES: OnceLock<GfTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        // GF(2^8) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        for i in 0..255 {
            exp[i] = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= 0x11d;
            }
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        GfTables { exp, log }
    })
}

#[inline]
fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let t = tables();
    let idx = t.log[a as usize] as usize + t.log[b as usize] as usize;
    t.exp[idx % 255]
}

#[inline]
fn gf_inv(a: u8) -> u8 {
    debug_assert!(a != 0);
    let t = tables();
    t.exp[255 - t.log[a as usize] as usize]
}

fn validate_params(k: usize, r: usize) -> Result<()> {
    if k == 0 || r == 0 {
        return Err(Error::Fec("k and r must be >= 1"));
    }
    if k + r > 255 {
        return Err(Error::Fec("k + r must be <= 255"));
    }
    Ok(())
}

/// Cauchy coefficient for parity row `parity_idx` (0..r) and data column
/// `data_idx` (0..k).
#[inline]
fn coeff(k: usize, parity_idx: usize, data_idx: usize) -> u8 {
    let x = (k + parity_idx) as u8;
    let y = data_idx as u8;
    gf_inv(x ^ y)
}

/// Encode `k` equal-length data shards into `r` parity shards.
pub fn encode(k: usize, r: usize, data: &[Vec<u8>], shard_len: usize) -> Result<Vec<Vec<u8>>> {
    validate_params(k, r)?;
    if data.len() != k {
        return Err(Error::Fec("wrong number of data shards"));
    }
    if data.iter().any(|d| d.len() != shard_len) {
        return Err(Error::Fec("data shard length mismatch"));
    }

    let mut parity = vec![vec![0u8; shard_len]; r];
    for p in 0..r {
        for d in 0..k {
            let c = coeff(k, p, d);
            let src = &data[d];
            let dst = &mut parity[p];
            for b in 0..shard_len {
                dst[b] ^= gf_mul(c, src[b]);
            }
        }
    }
    Ok(parity)
}

/// Reconstruct missing data shards in place.
///
/// `shards` has length `k + r`: indices `0..k` are data shards, `k..k+r` are
/// parity shards. Returns the number of recovered data shards.
pub fn reconstruct(
    k: usize,
    r: usize,
    shard_len: usize,
    shards: &mut [Option<Vec<u8>>],
) -> Result<usize> {
    validate_params(k, r)?;
    if shards.len() != k + r {
        return Err(Error::Fec("wrong shard array length"));
    }
    for shard in shards.iter().flatten() {
        if shard.len() != shard_len {
            return Err(Error::Fec("shard length mismatch"));
        }
    }

    let missing: Vec<usize> = (0..k).filter(|&i| shards[i].is_none()).collect();
    if missing.is_empty() {
        return Ok(0);
    }
    let available_parity: Vec<usize> = (k..k + r).filter(|&i| shards[i].is_some()).collect();
    if available_parity.len() < missing.len() {
        return Err(Error::Fec("not enough shards to reconstruct"));
    }

    let m = missing.len();
    let chosen_parity = &available_parity[..m];

    // M[row][col] = coeff for parity row `chosen_parity[row]`, missing data col.
    let mut matrix = vec![vec![0u8; m]; m];
    for (row, &p_idx) in chosen_parity.iter().enumerate() {
        for (col, &d_idx) in missing.iter().enumerate() {
            matrix[row][col] = coeff(k, p_idx - k, d_idx);
        }
    }

    // Gauss-Jordan inversion with Augmented [M | I].
    let mut aug = vec![vec![0u8; 2 * m]; m];
    for i in 0..m {
        for j in 0..m {
            aug[i][j] = matrix[i][j];
        }
        aug[i][m + i] = 1;
    }
    for col in 0..m {
        let pivot = (col..m)
            .find(|&row| aug[row][col] != 0)
            .ok_or(Error::Fec("singular erasure matrix"))?;
        aug.swap(col, pivot);
        let inv = gf_inv(aug[col][col]);
        for j in 0..2 * m {
            aug[col][j] = gf_mul(aug[col][j], inv);
        }
        for row in 0..m {
            if row == col {
                continue;
            }
            let factor = aug[row][col];
            if factor == 0 {
                continue;
            }
            for j in 0..2 * m {
                let v = gf_mul(factor, aug[col][j]);
                aug[row][j] ^= v;
            }
        }
    }

    // Right-hand side for each chosen parity shard:
    // parity[p] XOR sum_{known data d} coeff(p, d) * data[d].
    let mut rhs = vec![vec![0u8; shard_len]; m];
    for (row, &p_idx) in chosen_parity.iter().enumerate() {
        let p_data = shards[p_idx].as_ref().expect("parity shard present");
        rhs[row].copy_from_slice(p_data);
        let p_row = p_idx - k;
        for d_idx in 0..k {
            if let Some(data) = &shards[d_idx] {
                let c = coeff(k, p_row, d_idx);
                let src = data;
                let dst = &mut rhs[row];
                for b in 0..shard_len {
                    dst[b] ^= gf_mul(c, src[b]);
                }
            }
        }
    }

    // Solve: missing[col] = sum_row M^{-1}[col][row] * rhs[row].
    for col in 0..m {
        let mut recovered = vec![0u8; shard_len];
        for row in 0..m {
            let factor = aug[col][m + row]; // inverse matrix row col, col row
            if factor == 0 {
                continue;
            }
            let src = &rhs[row];
            let dst = &mut recovered;
            for b in 0..shard_len {
                dst[b] ^= gf_mul(factor, src[b]);
            }
        }
        shards[missing[col]] = Some(recovered);
    }

    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            out.push((state >> 33) as u8);
        }
        out
    }

    fn recovery_roundtrip(k: usize, r: usize, shard_len: usize, drop: &[usize]) {
        let data: Vec<Vec<u8>> = (0..k)
            .map(|i| pseudo_random(shard_len, i as u64 + 1))
            .collect();
        let parity = encode(k, r, &data, shard_len).unwrap();
        assert_eq!(parity.len(), r);

        let mut shards: Vec<Option<Vec<u8>>> = data.iter().cloned().map(Some).collect();
        shards.extend(parity.into_iter().map(Some));
        for &idx in drop {
            shards[idx] = None;
        }
        let recovered = reconstruct(k, r, shard_len, &mut shards).unwrap();
        assert_eq!(recovered, drop.iter().filter(|&&i| i < k).count());
        for i in 0..k {
            assert_eq!(shards[i].as_ref().unwrap(), &data[i], "shard {i} differs");
        }
    }

    #[test]
    fn simple_triple_parity() {
        // Classic (5,3) example: 4 data shards? Here k=3, r=2.
        recovery_roundtrip(3, 2, 64, &[1, 2]);
        recovery_roundtrip(4, 1, 100, &[0]);
        recovery_roundtrip(4, 2, 100, &[2, 3]);
        recovery_roundtrip(4, 2, 100, &[0, 3]);
    }

    #[test]
    fn drops_parity_shards_too() {
        recovery_roundtrip(4, 2, 128, &[1, 4]); // data + parity
        recovery_roundtrip(6, 3, 37, &[0, 2, 7]); // two data + one parity
        recovery_roundtrip(6, 3, 1, &[5, 6, 8]);
    }

    #[test]
    fn insufficient_shards_fails() {
        let k = 4;
        let r = 1;
        let data: Vec<Vec<u8>> = (0..k).map(|i| vec![i as u8; 16]).collect();
        let parity = encode(k, r, &data, 16).unwrap();
        let mut shards: Vec<Option<Vec<u8>>> = data.into_iter().map(Some).collect();
        shards.extend(parity.into_iter().map(Some));
        shards[0] = None;
        shards[1] = None; // two data shards missing, only one parity
        assert!(reconstruct(k, r, 16, &mut shards).is_err());
    }

    #[test]
    fn empty_parity_not_required_when_data_complete() {
        let data = vec![vec![1u8; 8], vec![2u8; 8]];
        let parity = encode(2, 1, &data, 8).unwrap();
        let mut shards: Vec<Option<Vec<u8>>> = data.iter().cloned().map(Some).collect();
        shards.extend(parity.into_iter().map(Some));
        assert_eq!(reconstruct(2, 1, 8, &mut shards).unwrap(), 0);
    }
}
