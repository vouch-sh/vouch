#![no_main]

use libfuzzer_sys::fuzz_target;
use vouch_server::test_utils;

fuzz_target!(|data: &[u8]| {
    // The KMS CiphertextForRecipient envelope is BER from an external
    // service; no input may panic the parser.
    test_utils::fuzz_parse_cms_envelope(data);
});
