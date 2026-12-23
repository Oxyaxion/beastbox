#![no_main]
// Arbitrary bytes into the MCP JSON-RPC envelope and every tool argument parser.
libfuzzer_sys::fuzz_target!(|data: &[u8]| beastbox::mcp::fuzz_mcp(data));
