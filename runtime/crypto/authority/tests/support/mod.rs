use minicbor::Encoder;
use sha2::{Digest, Sha256};

pub fn fixture(owner: &[u8], network: &str, size: u64, issued: u64, expires: u64) -> Vec<u8> {
    let mut e = Encoder::new(Vec::new());
    e.map(20).unwrap();
    e.u8(1).unwrap().str("bunker/public-release").unwrap();
    e.u8(2).unwrap().u8(1).unwrap();
    e.u8(3).unwrap().str(network).unwrap();
    e.u8(4).unwrap().bytes(owner).unwrap();
    e.u8(5).unwrap().bytes(&[5; 32]).unwrap();
    e.u8(6).unwrap().u8(1).unwrap();
    e.u8(7).unwrap().bytes(&[0; 32]).unwrap();
    e.u8(8).unwrap().bytes(&[8; 32]).unwrap();
    e.u8(9).unwrap().bytes(&[9; 32]).unwrap();
    e.u8(10).unwrap().bytes(&[0xab; 32]).unwrap();
    e.u8(11).unwrap().u64(size).unwrap();
    let chunks = size.div_ceil(16384);
    e.u8(12).unwrap().array(chunks).unwrap();
    for i in 0..chunks {
        e.bytes(&[i as u8 + 1; 32]).unwrap();
    }
    let wit = Sha256::digest(include_bytes!("../../../../../agent.wit"));
    let data = Sha256::digest(include_bytes!("../../../../../tests/fixtures/papers.tsv"));
    e.u8(13).unwrap().bytes(&wit).unwrap();
    e.u8(14).unwrap().bytes(&data).unwrap();
    e.u8(15).unwrap().str("paper-index").unwrap();
    e.u8(16)
        .unwrap()
        .str(&format!("/{network}/paper-index/1"))
        .unwrap();
    e.u8(17)
        .unwrap()
        .array(2)
        .unwrap()
        .str("search")
        .unwrap()
        .str("document")
        .unwrap();
    e.u8(18).unwrap().map(8).unwrap();
    for (i, v) in [262144, 0, 65536, 0, 67108864, 10000000, 1000, 2]
        .into_iter()
        .enumerate()
    {
        e.u8(i as u8 + 1).unwrap().u64(v).unwrap();
    }
    e.u8(19).unwrap().u64(issued).unwrap();
    e.u8(20).unwrap().u64(expires).unwrap();
    e.into_writer()
}
