// Uppercase ASCII letters. Leave all other bytes intact.
pub fn handle(
    _route: &[u8],
    input: &[u8],
    reply: &mut [u8],
) -> usize {
    assert!(input.len() <= reply.len());
    for (out, byte) in reply.iter_mut().zip(input) {
        *out = byte.to_ascii_uppercase();
    }
    input.len()
}
