#![no_main]
// Arbitrary file for `core/preview`: the JPEG/PNG/WebP/GIF decoders and our code (orientation, alpha compositing,
// shrink, rotation) never crash, and a result is always a readable JPEG no bigger than asked.
libfuzzer_sys::fuzz_target!(|data: &[u8]| beastbox::nc::thumb::fuzz(data));
