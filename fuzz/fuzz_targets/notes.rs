#![no_main]
// Arbitrary bytes into the Nextcloud Notes JSON request bodies, query parser, and path/title sanitizers.
libfuzzer_sys::fuzz_target!(|data: &[u8]| beastbox::nc::notes::fuzz_notes(data));
