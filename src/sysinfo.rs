use std::time::{SystemTime, UNIX_EPOCH};

/// Information from `uname(2)`.
#[derive(Debug, Clone)]
pub struct KernelInfo {
    pub release: String,
    pub version: String,
    pub machine: String,
}

#[derive(Debug, Clone)]
pub struct DistroInfo {
    pub id: String,
    pub version_id: String,
    pub pretty_name: String,
}

pub fn kernel_info() -> KernelInfo {
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut uts) } != 0 {
        return KernelInfo {
            release: "unknown".to_string(),
            version: "unknown".to_string(),
            machine: "unknown".to_string(),
        };
    }

    KernelInfo {
        release: c_char_array_to_string(&uts.release),
        version: c_char_array_to_string(&uts.version),
        machine: c_char_array_to_string(&uts.machine),
    }
}

fn c_char_array_to_string(value: &[libc::c_char]) -> String {
    let bytes = value
        .iter()
        .take_while(|byte| **byte != 0)
        .map(|byte| *byte as u8)
        .collect::<Vec<u8>>();
    String::from_utf8_lossy(&bytes).into_owned()
}

pub fn distro_info() -> DistroInfo {
    let mut info = DistroInfo {
        id: "unknown".to_string(),
        version_id: "unknown".to_string(),
        pretty_name: "unknown".to_string(),
    };

    let Ok(contents) = std::fs::read_to_string("/etc/os-release") else {
        return info;
    };

    for line in contents.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches('"').to_string();
        match key.trim() {
            "ID" => info.id = value,
            "VERSION_ID" => info.version_id = value,
            "PRETTY_NAME" => info.pretty_name = value,
            _ => {}
        }
    }

    info
}

/// Formats a `SystemTime` as `YYYY-MM-DDTHH:MM:SSZ` without extra crates.
pub fn format_utc(time: SystemTime) -> String {
    let seconds = match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_secs() as i64,
        Err(_) => 0,
    };
    let days = seconds.div_euclid(86_400);
    let seconds_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Howard Hinnant's `civil_from_days`: days since 1970-01-01 -> (y, m, d).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097; // [0, 146096]
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as u32;
    if month <= 2 {
        year += 1;
    }
    (year, month, day)
}

/// CLOCK_MONOTONIC nanoseconds, matching `bpf_ktime_get_ns()`.
pub fn monotonic_ns() -> u64 {
    let mut timespec: libc::timespec = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut timespec) };
    if rc != 0 {
        return 0;
    }
    (timespec.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(timespec.tv_nsec as u64)
}

/// Offset that converts a monotonic timestamp from the eBPF program into a
/// wall-clock Unix nanosecond timestamp.
pub fn wall_clock_offset_ns() -> i128 {
    let wall_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as i128)
        .unwrap_or(0);
    wall_ns - i128::from(monotonic_ns())
}

pub fn effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}
