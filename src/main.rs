use anyhow::{Context, Result};
use evdev::{AbsInfo, AbsoluteAxisCode, AttributeSet, Device, EventType, InputEvent, KeyCode, UinputAbsSetup, uinput::VirtualDevice};
use netstat2::{AddressFamilyFlags, ProtocolFlags};
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufWriter, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicU8};
use std::time::{Duration, SystemTime};
use std::{env, fs, io, sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
}};

const KEYBOARD_DEVICE: &str = "event4";

#[macro_export]
macro_rules! log {
    ($($arg:tt)*) => {
        println!("[{}] {}", chrono::Local::now().format("%H:%M:%S"), format_args!($($arg)*))
    };
}
#[macro_export]
macro_rules! elog {
    ($($arg:tt)*) => {
        eprintln!("[{}] {}", chrono::Local::now().format("%H:%M:%S"), format_args!($($arg)*))
    };
}

const CENTER: i32 = 0;
const FORWARD: i32 = (-32768.0 * 0.88) as i32;

const SOCKET_PATH: &str = "/tmp/GTA5LinuxToolsSock";
const BUF_DEVICE_CONNECTED: u8 = 0;
const BUF_RESTRICTING_NET: u8 = 1;

fn run_daemon() {
    fn set_restricting_net(restricting_net: &mut bool, cleanup: bool) {
        if let Some(pid) = find_gta5_pid() {
            fn switch_cgroup(restricting_net: &bool, pid: u32) -> bool {
                let file = if *restricting_net {
                    "/sys/fs/cgroup/cgroup.procs"
                } else {
                    "/sys/fs/cgroup/gta5_net_restriction/cgroup.procs"
                };
                if let Ok(_) = fs::write(file, pid.to_string()) {
                    log!("Net restriction {pid} set to {}", !restricting_net);
                    true
                } else {
                    log!("Failed to write {pid} to {file}");
                    false
                }
            }
            if switch_cgroup(&restricting_net, pid) {
                if let Ok(ns) = netstat2::get_sockets_info(
                    AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6,
                    ProtocolFlags::TCP | ProtocolFlags::UDP
                ) {
                    // restrict other associated pids, likely wineserver
                    let mut pids = HashSet::new();
                    let mut ports = Vec::new();
                    for info in ns {
                        // info.associated_pids == [&pid] only one, it's 127.0.0.1 -> 127.0.0.1
                        if info.associated_pids.len() > 1 && info.associated_pids.contains(&pid) {
                            if !*restricting_net {
                                ports.push(info.local_port());
                            }
                            for p in info.associated_pids {
                                if p != pid {
                                    pids.insert(p);
                                }
                            }
                        }
                    }
                    for p in pids {
                        switch_cgroup(&restricting_net, p);
                    }
                    for sport in ports {
                        let _ = Command::new("ss").arg("-K").arg("sport").arg(sport.to_string()).stdout(Stdio::null()).spawn();
                        log!("Kill socket sport {sport}")
                    }
                }
                *restricting_net = !*restricting_net;
            }
        } else if !cleanup {
            log!("Failed to find gta5 pid");
        }
    }
    fn cleanup() -> i32 {
        set_restricting_net(&mut true, true);
        Command::new("bash").arg("-c")
            .arg(format!(r#"
                chmod o-r /dev/input/{KEYBOARD_DEVICE}
                nft delete table inet gta5_net_filter
                rmdir /sys/fs/cgroup/gta5_net_restriction
            "#)).status().expect("Failed to get status").code().unwrap()
    }

    Command::new("bash").arg("-c")
        .arg(format!(r#"
            chmod o+r /dev/input/{KEYBOARD_DEVICE}
            mkdir /sys/fs/cgroup/gta5_net_restriction
            nft add table inet gta5_net_filter
            nft add chain inet gta5_net_filter output {{ type filter hook output priority -100 \; policy accept \; }}
            nft add rule inet gta5_net_filter output socket cgroupv2 level 1 "gta5_net_restriction" counter reject
        "#)).status().expect("Failed to get status").code().unwrap();

    let mut socket = loop {
        match UnixStream::connect(SOCKET_PATH) {
            Ok(s) => break s,
            Err(_) => {
                log!("Failed to connect to socket");
                std::thread::sleep(
                    Duration::from_millis(100)
                )
            },
        }
    };

    let mut buf = [0u8; 1];
    log!("Daemon started");

    let _ = ctrlc::set_handler(move || {
        // socket will close and exits program, if not, exit here after 5 sec
        std::thread::sleep(Duration::from_secs(5));
        log!("Force exiting daemon");
        std::process::exit(cleanup());
    });

    let mut restricting_net = false;

    loop {
        match socket.read(&mut buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(err) => {
                if err.kind() != io::ErrorKind::UnexpectedEof {
                    elog!("Failed to read from socket: {:?}", err);
                }
                break
            }
        }
        match buf[0] {
            BUF_DEVICE_CONNECTED => {
                let _ = Command::new("chmod").arg("o-r").arg(format!("/dev/input/{KEYBOARD_DEVICE}")).spawn();
            }
            BUF_RESTRICTING_NET => set_restricting_net(&mut restricting_net, false),
            _ => log!("Daemon - Unknown command {}", buf[0]),
        }
    }
    cleanup();
    log!("Daemon stopped");
}

fn anti_afk(gamepad: Arc<Mutex<VirtualDevice>>, last_input: &AtomicU64, moving: &AtomicU8) -> Result<()> {
    loop {
        std::thread::sleep(Duration::from_secs(60));
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?.as_secs();
        if moving.load(Ordering::Relaxed) == 0 && now - last_input.load(Ordering::Relaxed) > 60 * 3 {
            log!("Anti-afk");
            set_left_stick_x(&gamepad, 9000)?; // 8000 sometimes not work
            std::thread::sleep(Duration::from_millis(6)); // 5ms can work
            set_left_stick_x(&gamepad, 0)?;
            last_input.store(now, Ordering::Relaxed);
        }
    }
}

fn single_session(handling: &Arc<AtomicBool>) {
    if !handling.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
        log!("Already getting to single session");
        return;
    }
    let clone = handling.clone();
    std::thread::spawn(move || {
        let Some(pid) = find_gta5_pid() else {
            log!("Cannot find Gta5 pid");
            return
        };

        log!("Going single session: {pid}");
        unsafe { libc::kill(pid as i32, libc::SIGSTOP); }
        std::thread::sleep(Duration::from_millis(10001));
        unsafe { libc::kill(pid as i32, libc::SIGCONT); }
        log!("Single session done: {pid}");
        clone.store(false, Ordering::SeqCst);
    });
}

fn job_tp(steamjvp: &Vec<String>, i: usize) {
    let Some(value) = steamjvp.get(i) else {
        log!("Steamjvp of {i} did not fetch");
        return;
    };
    let arg = String::from("steam://rungame/3240220/76561199074735990/-steamjvp=") + value;
    let cmd = Command::new("steam").arg(&arg).spawn();
    log!("JobTP {i} {arg}: {}", cmd.is_ok());
}

fn main() -> Result<()> {
    if env::args().any(|arg| arg == "--daemon") {
        run_daemon();
        return Ok(());
    }

    let _ = fs::remove_file(SOCKET_PATH);
    let listener = UnixListener::bind(SOCKET_PATH)?;
    launch_daemon()?;

    let (mut socket, _) = listener.accept()?;
    let _ = fs::remove_file(SOCKET_PATH);
    drop(listener);

    let mut keyboard = find_keyboard().context("Failed to find keyboard")?;
    socket.write_all(&[BUF_DEVICE_CONNECTED]).expect("");

    let gamepad = Arc::new(Mutex::new(create_virtual_gamepad().context("Failed to create virtual gamepad")?));

    log!("Virtual gamepad created.");

    let moving = Arc::new(AtomicU8::new(0));
    let last_input = Arc::new(AtomicU64::new(0));
    fn on_move(value: &AtomicU8, last_input: &AtomicU64, mask: u8, event: &InputEvent) {
        let holding = match event.value() { 0 => false, 1 => true, _ => return };
        if holding {
            if is_gta5_active() {
                value.fetch_or(mask, Ordering::Relaxed);
            }
        } else {
            if value.fetch_and(!mask, Ordering::Relaxed) & mask != 0 {
                let timestamp = event.timestamp().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
                last_input.store(timestamp, Ordering::Relaxed);
            }
        }
    }

    let running = Arc::new(AtomicBool::new(true));
    let signal = Arc::clone(&running);
    ctrlc::set_handler(move || {
        signal.store(false, Ordering::SeqCst);
    })?;

    let clone_gamepad = Arc::clone(&gamepad);
    let clone_last_inp = Arc::clone(&last_input);
    let clone_moving = Arc::clone(&moving);
    std::thread::spawn(move || anti_afk(clone_gamepad, clone_last_inp.as_ref(), clone_moving.as_ref()));

    let single_session_handing = Arc::new(AtomicBool::new(false));
    let steamjvp = fetch_steamjvp();

    println!();
    log!("Ready!");

    let mut enable_sprint = true;

    let mut holding_shift = false;
    let mut holding_alt = false;

    while running.load(Ordering::SeqCst) {
        match keyboard.fetch_events() {
            Ok(events) => {
                for event in events {
                    macro_rules! require_alt_and_down {
                        () => { if !holding_alt || event.value() != 1 { continue } };
                    }
                    macro_rules! is_key_down_or_released {
                        () => { match event.value() { 0 => false, 1 => true, _ => continue } };
                    }
                    macro_rules! job_tp_macro {
                        ($i:expr) => {{
                            require_alt_and_down!();
                            job_tp(&steamjvp, $i)
                        }};
                    }
                    if event.event_type() != EventType::KEY { continue }
                    match KeyCode::new(event.code()) {
                        KeyCode::KEY_W => on_move(moving.as_ref(), last_input.as_ref(), 0b0001, &event),
                        // KeyCode::KEY_A => on_move(moving.as_ref(), last_input.as_ref(), 0b0010, &event),
                        // KeyCode::KEY_S => on_move(moving.as_ref(), last_input.as_ref(), 0b0100, &event),
                        // KeyCode::KEY_D => on_move(moving.as_ref(), last_input.as_ref(), 0b1000, &event),
                        KeyCode::KEY_LEFTALT => holding_alt = is_key_down_or_released!(),
                        KeyCode::KEY_LEFTSHIFT => {
                            let old_state = holding_shift;
                            holding_shift = is_key_down_or_released!();

                            if enable_sprint && old_state != holding_shift {
                                if holding_shift && !is_gta5_active() {
                                    continue
                                }
                                set_left_stick_y(&gamepad, if holding_shift { FORWARD } else { CENTER })?;
                            }
                        }
                        KeyCode::KEY_EQUAL => {
                            if event.value() != 1 { continue }
                            enable_sprint = !enable_sprint;
                            set_left_stick_y(&gamepad, CENTER)?;
                            log!("Enable Controller Sprint: {enable_sprint}")
                        }
                        KeyCode::KEY_E => job_tp_macro!(0),
                        KeyCode::KEY_R => job_tp_macro!(1),
                        KeyCode::KEY_T => job_tp_macro!(2),
                        KeyCode::KEY_F8 => {
                            require_alt_and_down!();
                            socket.write_all(&[BUF_RESTRICTING_NET]).expect("");
                        }
                        KeyCode::KEY_1 => {
                            require_alt_and_down!();
                            single_session(&single_session_handing)
                        }
                        KeyCode::KEY_ESC | KeyCode::KEY_GRAVE => {
                            require_alt_and_down!();
                            kill_all_gta5_pids();
                            if event.code() == KeyCode::KEY_ESC.0 {
                                try_clean_pc_settings_bin()
                            }
                        }
                        _ => {}
                    }
                }
            }

            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            Err(err) => {
                elog!("Keyboard error: {}", err);
                break;
            }
        }
    }

    println!();
    log!("Exiting...");

    Ok(())
}

fn is_gta5_active() -> bool{
    active_win_pos_rs::get_active_window().expect("Failed to get window").title == "Grand Theft Auto V"
}

fn fetch_steamjvp() -> Vec<String> {
    let mut easy = curl::easy::Easy::new();
    let mut buf = Vec::new();

    let mut result = Vec::new();

    if let Ok(ip) = curl_fetch(&mut easy, &mut buf, "https://ip.lxcoo.top/")
        && let Ok(quell) = curl_fetch(&mut easy, &mut buf, format!("http://{ip}:52014/").as_ref())
        && quell.starts_with("# QuellGTA-SteamJVP")
    {
        let mut split = quell.split("\r\n");
        split.next();
        for _ in 0..2 {
            result.push(split.next().unwrap().trim().to_string());
        }
    } else {
        elog!("Failed to fetch steamJvp from QuellGTA");
    }

    if let Ok(xymm) = curl_fetch(&mut easy, &mut buf, "https://xymmgame.cn/GTA5/bot.txt") {
        result.push(xymm);
    } else {
        elog!("Failed to fetch steamJvp from xymm");
    }

    result
}

fn curl_fetch(easy: &mut curl::easy::Easy, buf: &mut Vec<u8>, url: &str) -> Result<String> {
    buf.clear();
    easy.url(url)?;
    let mut transfer = easy.transfer();
    transfer.write_function(|data| {
        buf.extend_from_slice(data);
        Ok(data.len())
    })?;
    transfer.perform()?;
    drop(transfer);

    Ok(String::from_utf8_lossy(buf).to_string())
}


fn abs_setup(code: AbsoluteAxisCode, min: i32, max: i32, ) -> UinputAbsSetup {
    UinputAbsSetup::new(code, AbsInfo::new(0, min, max, 0, 0, 0))
}

fn create_virtual_gamepad() -> Result<VirtualDevice> {
    let mut keys = AttributeSet::<KeyCode>::new();

    for key in [
        KeyCode::BTN_SOUTH, KeyCode::BTN_EAST, KeyCode::BTN_NORTH, KeyCode::BTN_WEST,
        KeyCode::BTN_TL, KeyCode::BTN_TR,
        KeyCode::BTN_SELECT, KeyCode::BTN_START, KeyCode::BTN_MODE,
        KeyCode::BTN_THUMBL, KeyCode::BTN_THUMBR,
    ] {
        keys.insert(key);
    }

    let builder = VirtualDevice::builder()?
        .name("Virtual Xbox Controller")
        .with_keys(&keys)?
        .with_absolute_axis(&abs_setup(AbsoluteAxisCode::ABS_X, -32768, 32767))?
        .with_absolute_axis(&abs_setup(AbsoluteAxisCode::ABS_Y, -32768, 32767))?

        .with_absolute_axis(&abs_setup(AbsoluteAxisCode::ABS_RX, -32768, 32767))?
        .with_absolute_axis(&abs_setup(AbsoluteAxisCode::ABS_RY, -32768, 32767))?

        .with_absolute_axis(&abs_setup(AbsoluteAxisCode::ABS_Z, 0, 255))?
        .with_absolute_axis(&abs_setup(AbsoluteAxisCode::ABS_RZ, 0, 255))?

        .with_absolute_axis(&abs_setup(AbsoluteAxisCode::ABS_HAT0X, -1, 1))?
        .with_absolute_axis(&abs_setup(AbsoluteAxisCode::ABS_HAT0Y, -1, 1))?;

    let gamepad = builder.build()?;

    Ok(gamepad)
}

fn gamepad_emit(gamepad: &mut VirtualDevice, code: u16, value: i32) -> io::Result<()> {
    let event = InputEvent::new(EventType::ABSOLUTE.0, code, value);
    gamepad.emit(&[event])
}
fn set_left_stick_x(gamepad: &Arc<Mutex<VirtualDevice>>, value: i32) -> io::Result<()> {
    gamepad_emit(&mut gamepad.lock().unwrap(), AbsoluteAxisCode::ABS_X.0, value)
}
fn set_left_stick_y(gamepad: &Arc<Mutex<VirtualDevice>>, value: i32) -> io::Result<()> {
    gamepad_emit(&mut gamepad.lock().unwrap(), AbsoluteAxisCode::ABS_Y.0, value)
}

fn find_keyboard() -> Result<Device> {
    let input_dir = fs::read_dir("/dev/input")
        .context("Cannot read /dev/input")?;

    let mut err: Option<anyhow::Error> = None;

    for entry in input_dir {
        let entry = entry?;

        let filename = entry.file_name();

        if !filename.to_string_lossy().starts_with("event") {
            continue;
        }

        let path = entry.path();

        let device = match Device::open(&path) {
            Ok(d) => d,
            Err(e) => {
                err = Some(e.into());
                continue;
            }
        };

        let Some(keys) = device.supported_keys() else {
            continue;
        };

        if !keys.contains(KeyCode::KEY_LEFTSHIFT) {
            continue;
        }

        let name = device.name().unwrap_or("Unknown");

        log!("Using Keyboard: {}", name);
        log!("Device Path: {}", path.display());

        device.set_nonblocking(true)?;

        return Ok(device);
    }

    if let Some(err) = err {
        return Err(err);
    }

    anyhow::bail!("No keyboard found")
}

fn find_gta5_pid() -> Option<u32> {
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let pid_str = file_name.to_string_lossy();

            if let Ok(pid) = pid_str.parse::<u32>() {
                if let Ok(name) = fs::read_to_string(format!("/proc/{pid}/comm")) {
                    if name.trim() == "GTA5_Enhanced.e" {
                        return Some(pid)
                    }
                }
            }
        }
    }

    None
}

fn kill_all_gta5_pids() {
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let pid_str = file_name.to_string_lossy();

            if let Ok(pid) = pid_str.parse::<u32>() {
                if let Ok(name) = fs::read_to_string(format!("/proc/{pid}/comm")) {
                    let nice_name = name.trim();
                    fn kill_pid(pid: u32) {
                        unsafe { libc::kill(pid as i32, libc::SIGKILL); }
                    }
                    match nice_name {
                        "GTA5_Enhanced.e" | "PlayGTAV.exe" => {
                            log!("Kill {pid} {nice_name}");
                            kill_pid(pid);
                        }
                        "Launcher.exe" => {
                            if let Ok(cmd) = fs::read_to_string(format!("/proc/{pid}/cmdline")) {
                                if cmd.starts_with("C:\\Program Files\\Rockstar Games\\Launcher\\Launcher.exe") {
                                    log!("Kill {pid} {nice_name}");
                                    kill_pid(pid);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

fn launch_daemon() -> io::Result<Child> {
    let mut cmd = Command::new("sudo");
    cmd.arg(env::current_exe()?).arg("--daemon");
    cmd.stdin(Stdio::null());

    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(move || {
            // Make sure it exits when parent exits, not sure if necessary
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGINT, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    cmd.spawn()
}

fn try_clean_pc_settings_bin() {
    if let Err(e) = clean_pc_settings_bin() {
        log!("{e:?}");
    }
}

fn clean_pc_settings_bin() -> Result<()> {
    fn get_pc_settings_bin() -> Option<PathBuf> {
        for lib in steamlocate::locate().unwrap().libraries().unwrap() {
            let Ok(lib) = lib else { continue };
            for app in lib.apps() {
                if let Ok(app) = app && app.app_id == 3240220 {
                    let path = lib.path().join(Path::new("steamapps/compatdata/3240220/pfx/drive_c/users/steamuser/Documents/Rockstar Games/GTAV Enhanced/Profiles/"));
                    let f = fs::read_dir(path).unwrap()
                        .filter_map(Result::ok)
                        .filter(|e| e.path().is_dir())
                        .max_by_key(|e| e.metadata().and_then(|m| m.modified()).ok())
                        .map(|e| e.path().join(Path::new("pc_settings.bin")));
                    return f
                }
            }
        }
        None
    }
    let Some(path) = get_pc_settings_bin() else {
        log!("Cannot find pc_settings.bin");
        return Ok(());
    };
    if !fs::exists(&path).unwrap_or_else(|_| false) {
        log!("pc_settings.bin is not exist");
        return Ok(());
    }
    let mut file = File::open(&path)?;
    let count = file.metadata()?.len() as usize / 8;
    let mut buf = vec![[0i32; 2]; count];
    let reader = unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, count * 8) };
    file.read_exact(reader)?;

    let backup = path.with_file_name(path.file_name().unwrap().to_str().unwrap().to_owned() + ".backup");
    if backup.exists() {
        fs::remove_file(&backup)?;
    }
    fs::hard_link(&path, &backup)?;

    // ID list from GTAOL_PC设置编辑器V3.4.e
    let id_whitelist: HashSet<i32> = HashSet::from([0, 1, 2, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 100, 203,
        204, 205, 207, 208, 211, 212, 213, 220, 221, 222, 223, 224, 225, 226, 227, 228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238,
        239, 240, 241, 242, 243, 244, 245, 251, 260, 261, 262, 300, 301, 302, 303, 304, 305, 306, 307, 308, 310, 311, 312, 313, 314, 315,
        316, 317, 318, 320, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 333, 334, 335, 336, 337, 338, 339, 340, 412, 415, 710,
        720, 721, 722, 723, 724, 725, 726, 727, 728, 729, 750, 751, 752, 753, 754, 755, 756, 757, 758, 759, 760, 761, 762, 800, 801, 802,
        803, 804, 805, 806, 807, 810, 811, 900, 950, 951, 952, 953, 954, 955, 956, 957, 958, 960, 961, 962, 964]);
    let tmp = path.with_file_name(path.file_name().unwrap().to_str().unwrap().to_owned() + ".tmp");
    let file = File::create(&tmp)?;
    let mut writer = BufWriter::new(file);

    for [a, b] in buf {
        if id_whitelist.contains(&a) {
            writer.write_all(&a.to_le_bytes())?;
            writer.write_all(&b.to_le_bytes())?;
        }
    }

    writer.flush()?;
    fs::rename(tmp, &path)?;

    log!("cleaned pc_settings.bin");
    Ok(())
}