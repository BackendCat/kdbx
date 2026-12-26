//! Test driver for the optimized executable. Each record is a key, two blocks and a little-endian count.

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    let records = std::fs::read(&arguments[1]).unwrap();
    let mut answers = Vec::new();
    let mut remaining = records.as_slice();
    while let Some((record, rest)) = remaining.split_first_chunk::<72>() {
        let mut key = [0; 32];
        let mut blocks = [0; 32];
        let mut count = [0; 8];
        key.copy_from_slice(&record[..32]);
        blocks.copy_from_slice(&record[32..64]);
        count.copy_from_slice(&record[64..]);

        let encrypted = aes::aes256_repeated(&key, &blocks, u64::from_le_bytes(count));
        answers.extend_from_slice(&encrypted);
        remaining = rest;
    }
    assert!(remaining.is_empty());
    std::fs::write(&arguments[2], &answers).unwrap();
}
