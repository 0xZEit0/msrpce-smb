#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = msrpce_smb::Smb2Packet::decode(data);
});
