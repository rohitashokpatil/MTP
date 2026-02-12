use libafl_bolts::rands::{Rand, StdRand};
use libafl_bolts::current_nanos;
use std::fs::File;
use std::io::Write;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

const QEMU_BIN: &str = "/home/rohit/fuzz_work/qemu-dist/bin/qemu-system-x86_64";
const KERNEL: &str = "/home/rohit/fuzz_work/linux-6.6.1/arch/x86/boot/bzImage";
const INITRD: &str = "/home/rohit/fuzz_work/rootfs.cpio.gz";
const PLUGIN: &str = "/home/rohit/fuzz_work/tracer_plugin.so";
const INPUT_FILE: &str = "/home/rohit/fuzz_work/fuzzer_input.bin";
const SNAPSHOT_DISK: &str = "/home/rohit/fuzz_work/snapshot.qcow2";
const SNAPSHOT_TAG: &str = "ready_state";

fn main() {
    println!("[*] Starting High-Speed Snapshot Fuzzer...");
    let mut rng = StdRand::with_seed(current_nanos());
    let mut counter: u64 = 0;

    loop {
        counter += 1;
        
        // 1. Mutate Input
        let size = rng.between(1, 1024) as usize; 
        let mut buffer = vec![0u8; size];
        for i in 0..size { buffer[i] = rng.between(0, 255) as u8; }
        let mut file = File::create(INPUT_FILE).unwrap();
        file.write_all(&buffer).unwrap();

        // 2. Launch QEMU
        // Because the snapshot starts at the shell, and the 'init' script
        // contains 'mount /dev/sdb', it will parse the new INPUT_FILE immediately.
        let mut child = Command::new(QEMU_BIN)
            .arg("-kernel").arg(KERNEL)
            .arg("-initrd").arg(INITRD)
            .arg("-nographic")
            .arg("-append").arg("console=ttyS0 earlyprintk=serial nokaslr")
            .arg("-drive").arg(format!("file={},format=qcow2", SNAPSHOT_DISK))
            .arg("-device").arg("qemu-xhci,id=xhci")
            .arg("-drive").arg(format!("file={},format=raw,id=usbdisk,if=none,readonly=on", INPUT_FILE))
            .arg("-device").arg("usb-storage,bus=xhci.0,drive=usbdisk,id=myusb")
            .arg("-plugin").arg(format!("file={}", PLUGIN))
            .arg("-loadvm").arg(SNAPSHOT_TAG)
            .stdout(Stdio::inherit()) // See the "Triggering USB Fuzz Scan" message
            .stderr(Stdio::inherit())
            .spawn()
            .expect("Failed to start QEMU");

        // 3. Wait for the kernel to finish the mount/parse attempt
        thread::sleep(Duration::from_millis(1500));

        // 4. Kill and Repeat
        let _ = child.kill();
        let _ = child.wait();
        
        if counter % 5 == 0 {
            println!("[+] Completed {} iterations", counter);
        }
    }
}
