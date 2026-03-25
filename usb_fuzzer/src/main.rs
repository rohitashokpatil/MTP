use std::{env, path::PathBuf};
use libafl::{
    corpus::{InMemoryCorpus, OnDiskCorpus, Testcase, Corpus},
    feedbacks::{CrashFeedback, MaxMapFeedback},
    fuzzer::{Fuzzer, StdFuzzer},
    inputs::{BytesInput, HasTargetBytes},
    monitors::SimpleMonitor,
    mutators::{scheduled::havoc_mutations, StdScheduledMutator},
    observers::StdMapObserver,
    schedulers::QueueScheduler,
    stages::StdMutationalStage,
    state::{StdState, HasCorpus},
    events::SimpleEventManager,
    executors::ExitKind,
};
use libafl_qemu::{emu::Emulator, Regs, QemuExecutor, QemuHooks};
use libafl_bolts::{tuples::tuple_list, AsSlice, rands::StdRand};

fn main() {
    // --- 1. QEMU Arguments (Normal Boot, NO Disk Snapshots!) ---
    let args: Vec<String> = vec![
        "qemu-system-x86_64".to_string(),
        "-cpu".to_string(), "max".to_string(),
        "-L".to_string(), "/usr/share/seabios".to_string(),
        "-L".to_string(), "/usr/share/qemu".to_string(),
        "-kernel".to_string(), "../linux-6.6.1/linux-6.12.9/arch/x86/boot/bzImage".to_string(),
        "-initrd".to_string(), "../rootfs_fuzz.cpio.gz".to_string(),
        "-append".to_string(), "console=ttyS0 earlyprintk=serial nokaslr root=/dev/ram0 rdinit=/init".to_string(),
        "-m".to_string(), "2G".to_string(),
	"-drive".to_string(), "file=../snapshot.qcow2,format=qcow2".to_string(),
        "-device".to_string(), "qemu-xhci,id=xhci".to_string(), 
        "-net".to_string(), "none".to_string(),
        "-serial".to_string(), "mon:stdio".to_string(), 
        "-nographic".to_string(),
    ];

    let emu = Emulator::new(&args, &vec![]).expect("Failed to initialize Emulator");

    // --- 2. The Dynamic Tripwire Setup ---
    let entry_ptr: u64 = 0xffffffff8204e410;
    emu.set_breakpoint(entry_ptr);

    println!("\n=======================================================");
    println!("[*] VM is Booting...");
    println!("[*] WAIT for the boot logs to stop.");
    println!("[*] Then press Ctrl+A, then C to open the QEMU monitor.");
    println!("[*] Type: device_add usb-mouse,bus=xhci.0,id=mouse1");
    println!("=======================================================\n");

    let mut ret_addr: u64 = 0;

    // --- 3. The Capture Loop ---
    loop {
        let _ = unsafe { emu.run() };
        
        // Check if we hit our tripwire
        if let Ok(rip) = emu.read_reg::<Regs, u64>(Regs::Rip) {
            if rip == entry_ptr {
                println!("\n[+] TRIPWIRE HIT! Intercepted usb_hcd_giveback_urb at {:#x}", rip);
                
                // Magic: Dynamically read the function's return address from the stack
                if let Ok(rsp) = emu.read_reg::<Regs, u64>(Regs::Rsp) {
                    let mut ret_bytes = [0u8; 8];
                    unsafe { emu.read_mem(rsp, &mut ret_bytes) };
                    ret_addr = u64::from_le_bytes(ret_bytes);
                    println!("[+] Dynamically bounded function return address: {:#x}", ret_addr);
                }
                break; // Exit the boot loop!
            }
        }
    }

    // --- 4. Arm the Fuzzer Bounds ---
    emu.remove_breakpoint(entry_ptr); // Let the CPU pass the entry point
    emu.set_breakpoint(ret_addr);     // Trap the CPU when the function finishes!
    
    println!("[+] Capturing live high-speed RAM snapshot...");
    emu.save_snapshot("fast_ram_state", true);

    // --- 5. Fuzzer Components ---
    static mut COVERAGE_MAP: [u8; 65536] = [0u8; 65536];
    #[allow(static_mut_refs)]
    let observer = unsafe { StdMapObserver::new("coverage", &mut COVERAGE_MAP) };

    let monitor = SimpleMonitor::new(|s| println!("{}", s));
    let mut mgr = SimpleEventManager::new(monitor);
    let mut feedback = MaxMapFeedback::new(&observer);
    let mut objective = CrashFeedback::new();

    let mut state = StdState::new(
        StdRand::with_seed(42),
        InMemoryCorpus::new(),
        OnDiskCorpus::new(PathBuf::from("./crashes")).unwrap(),
        &mut feedback,
        &mut objective,
    ).expect("Failed to create state");

    let scheduler = QueueScheduler::new();
    let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);
    let mut stages = tuple_list!(StdMutationalStage::new(StdScheduledMutator::new(havoc_mutations())));

    let mut hooks = QemuHooks::new(emu.clone(), tuple_list!());
    
    // --- 6. The High-Speed Harness ---
    let mut harness = |input: &BytesInput| {
        emu.load_snapshot("fast_ram_state", true); 

        let bytes = input.target_bytes();
        
        // Inject malicious URB data
        if let Ok(urb_ptr) = emu.read_reg::<Regs, u64>(Regs::Rdi) {
            let transfer_buffer_ptr_addr = urb_ptr + 0x60; 
            let mut buffer_ptr_bytes = [0u8; 8];
            unsafe {
                emu.read_mem(transfer_buffer_ptr_addr, &mut buffer_ptr_bytes);
                let guest_data_addr = u64::from_le_bytes(buffer_ptr_bytes);
                let data = bytes.as_slice();
                let len = std::cmp::min(data.len(), 512); 
                emu.write_mem(guest_data_addr, &data[..len]);
            }
        }

        // Run the VM until it hits our return address breakpoint
        match unsafe { emu.run() } {
            Ok(_) => ExitKind::Ok,
            Err(_) => ExitKind::Crash,
        }
    };

    let mut executor = QemuExecutor::new(
        &mut hooks,
        &mut harness,
        tuple_list!(observer),
        &mut fuzzer,
        &mut state,
        &mut mgr,
    ).expect("Failed to create executor");

    if state.must_load_initial_inputs() {
        state.corpus_mut().add(Testcase::new(BytesInput::new(vec![0; 64]))).unwrap(); 
    }

    println!("[*] Launching execution loop...");
    fuzzer.fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr).unwrap();
}
