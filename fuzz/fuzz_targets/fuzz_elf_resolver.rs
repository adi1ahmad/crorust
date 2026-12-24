#![no_main]

use crorust_common::read_elf_dt_needed_direct;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = read_elf_dt_needed_direct(data);
});
