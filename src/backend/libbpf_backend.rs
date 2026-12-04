use std::cell::RefCell;
use std::ffi::OsStr;
use std::os::fd::{AsFd, OwnedFd};
use std::rc::Rc;
use std::time::Instant;

use libbpf_rs::{
    ErrorKind, MapCore, MapFlags, Object, ObjectBuilder, RingBufferBuilder, Xdp, XdpFlags,
};

use crate::capture::{
    check_interface, check_kernel, count_reached, install_signal_handlers, monotonic_timestamp_ns,
    prepare, print_capture_summary, print_startup, read_promisc_state, require_root,
    stop_requested, wall_clock_offset_ns, warn_limitations, StopReason, POLL_SLICE,
};
use crate::cli::CaptureArgs;
use crate::error::{interface, internal, permission, ProbeError};
use crate::model::{parse_record, Mode};
use crate::net::PromiscGuard;
use crate::pcapng::PcapNgWriter;

/// libbpf-rs comparison PoC.
///
/// It loads the same clang-compiled object as the aya backend, attaches XDP
/// with driver mode first and skb mode second, consumes the ring buffer with
/// `libbpf_rs::RingBuffer`, and writes the same pcapng format. It exists to
/// compare build complexity, license and CI reproducibility; the primary probe
/// uses aya.
pub fn run(args: CaptureArgs) -> Result<(), ProbeError> {
    let config = prepare(&args)?;
    require_root()?;
    let ifindex = check_interface(&config.iface)?;
    check_kernel()?;
    install_signal_handlers()?;

    let writer = PcapNgWriter::create(
        &config.output,
        &config.iface,
        config.snaplen,
        env!("CARGO_PKG_VERSION"),
    )?;
    let promisc = if config.set_promisc {
        Some(PromiscGuard::enable(&config.iface)?)
    } else {
        None
    };

    let mut builder = ObjectBuilder::default();
    let open = builder
        .open_memory(::aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/xdp_capture.o"
        )))
        .map_err(map_object_open_error)?;
    let object = open.load().map_err(map_object_load_error)?;

    // Apply the requested snaplen before attaching, exactly like the aya
    // backend. Without this the program would always fall back to its built-in
    // default and `--snaplen 64` / `--snaplen 65535` would be ignored.
    {
        let config_map = object
            .maps()
            .find(|map| map.name() == OsStr::new("config"))
            .ok_or_else(|| internal("libbpf object is missing the `config` map"))?;
        let snaplen = config.snaplen.to_ne_bytes();
        config_map
            .update(&0u32.to_ne_bytes(), &snaplen, MapFlags::ANY)
            .map_err(|error| {
                internal(format!("failed to write snaplen to `config` map: {error}"))
            })?;
    }

    let (mode, detacher) = attach(&object, ifindex)?;
    print_startup(
        "libbpf-rs",
        &config,
        ifindex,
        mode,
        crate::model::RING_BUFFER_BYTES,
        read_promisc_state(&config.iface),
    );
    warn_limitations(&config);

    let events_map = object
        .maps()
        .find(|map| map.name() == OsStr::new("events"))
        .ok_or_else(|| internal("libbpf object is missing the `events` map"))?;
    let drops_map = object
        .maps()
        .find(|map| map.name() == OsStr::new("drops"))
        .ok_or_else(|| internal("libbpf object is missing the `drops` map"))?;

    let sink = Rc::new(RefCell::new(Sink {
        writer: Some(writer),
        count: config.count,
        written: 0,
        user_drops: 0,
        offset_ns: wall_clock_offset_ns(),
        stop: false,
        write_error: None,
    }));

    let callback_sink = Rc::clone(&sink);
    let mut ring_builder = RingBufferBuilder::new();
    ring_builder
        .add(&events_map, move |data: &[u8]| -> i32 {
            if callback_sink.borrow_mut().handle(data) {
                0
            } else {
                -1
            }
        })
        .map_err(|error| map_libbpf_error("register ring buffer callback", error))?;
    let ring = ring_builder
        .build()
        .map_err(|error| map_libbpf_error("build ring buffer", error))?;

    let start = Instant::now();
    let stop_reason;
    loop {
        let poll_result = ring.poll(POLL_SLICE);
        if sink.borrow().stop {
            let written = sink.borrow().written;
            stop_reason = if count_reached(config.count, written) {
                StopReason::Count
            } else {
                StopReason::Timeout
            };
            break;
        }
        if let Err(error) = poll_result {
            let interrupted = matches!(error.kind(), ErrorKind::Interrupted);
            if interrupted && stop_requested() {
                stop_reason = StopReason::Signal;
                break;
            }
            if interrupted {
                continue;
            }
            return Err(map_libbpf_error("poll ring buffer", error));
        }

        let written = sink.borrow().written;
        if count_reached(config.count, written) {
            stop_reason = StopReason::Count;
            break;
        }
        if stop_requested() {
            stop_reason = StopReason::Signal;
            break;
        }
        if let Some(limit) = config.timeout {
            if start.elapsed() >= limit {
                stop_reason = StopReason::Timeout;
                break;
            }
        }
    }

    drop(ring);
    let mut sink = Rc::try_unwrap(sink)
        .map_err(|_| internal("ring buffer still holds the capture sink after shutdown"))?
        .into_inner();

    let writer = sink
        .writer
        .take()
        .ok_or_else(|| internal("pcapng writer disappeared before finalisation"))?;

    if let Some(error) = sink.write_error.take() {
        cleanup(detacher, promisc, writer);
        return Err(error);
    }

    let drops_result = read_drops(&drops_map);

    // Persist the capture before detaching or reporting drop-counter errors.
    if let Err(error) = writer.finish() {
        restore_promisc(promisc);
        return Err(error);
    }

    let kernel_drops = match drops_result {
        Ok(drops) => drops,
        Err(error) => {
            if let Err(detach_error) = detacher.detach() {
                eprintln!("warning: failed to detach XDP after drop-counter error: {detach_error}");
            }
            restore_promisc(promisc);
            return Err(error);
        }
    };

    if let Err(error) = detacher.detach() {
        restore_promisc(promisc);
        return Err(error);
    }

    let reason = stop_reason;
    print_capture_summary(
        "libbpf-rs",
        mode,
        reason,
        sink.written,
        kernel_drops,
        sink.user_drops,
        &config.output,
    );

    if let Some(guard) = promisc {
        guard.restore()?;
    }
    Ok(())
}

fn attach(object: &Object, ifindex: u32) -> Result<(Mode, XdpDetacher), ProbeError> {
    let ifindex =
        i32::try_from(ifindex).map_err(|_| interface("interface index does not fit in i32"))?;
    let program = object
        .progs()
        .find(|program| program.name() == OsStr::new("xdp_capture"))
        .ok_or_else(|| internal("libbpf object is missing the `xdp_capture` program"))?;
    let fd = program
        .as_fd()
        .try_clone_to_owned()
        .map_err(|error| internal(format!("failed to duplicate program fd: {error}")))?;
    let detach_fd = fd.try_clone().map_err(|error| {
        internal(format!(
            "failed to duplicate program fd for detach: {error}"
        ))
    })?;

    let xdp = Xdp::new(fd.as_fd());
    match xdp.attach(ifindex, XdpFlags::DRV_MODE) {
        Ok(()) => Ok((
            Mode::Native,
            XdpDetacher {
                fd: detach_fd,
                ifindex,
                flags: XdpFlags::DRV_MODE.bits(),
                armed: true,
            },
        )),
        Err(driver_error) => {
            if matches!(driver_error.kind(), ErrorKind::PermissionDenied) {
                return Err(permission(format!(
                    "attaching XDP in native mode was denied: {driver_error}"
                )));
            }
            if matches!(driver_error.kind(), ErrorKind::AlreadyExists) {
                return Err(interface(format!(
                    "an XDP program appears to be already attached to ifindex {ifindex}: \
                     {driver_error}"
                )));
            }

            match xdp.attach(ifindex, XdpFlags::SKB_MODE) {
                Ok(()) => Ok((
                    Mode::Generic,
                    XdpDetacher {
                        fd: detach_fd,
                        ifindex,
                        flags: XdpFlags::SKB_MODE.bits(),
                        armed: true,
                    },
                )),
                Err(generic_error) => {
                    if matches!(generic_error.kind(), ErrorKind::PermissionDenied) {
                        Err(permission(format!(
                            "attaching XDP in generic mode was denied: {generic_error}"
                        )))
                    } else {
                        Err(interface(format!(
                            "XDP attach failed; native attempt: {driver_error}; \
                             generic attempt: {generic_error}"
                        )))
                    }
                }
            }
        }
    }
}

fn read_drops(map: &libbpf_rs::Map<'_>) -> Result<u64, ProbeError> {
    let key = 0u32.to_ne_bytes();
    let Some(values) = map
        .lookup_percpu(&key, MapFlags::ANY)
        .map_err(|error| internal(format!("failed to read per-CPU drop counters: {error}")))?
    else {
        return Ok(0);
    };

    let mut total = 0u64;
    for value in values {
        let bytes: [u8; 8] = value
            .get(..8)
            .and_then(|slice| slice.try_into().ok())
            .ok_or_else(|| internal("per-CPU drop counter is not 8 bytes"))?;
        total = total.saturating_add(u64::from_ne_bytes(bytes));
    }
    Ok(total)
}

fn restore_promisc(promisc: Option<PromiscGuard>) {
    if let Some(guard) = promisc {
        if let Err(error) = guard.restore() {
            eprintln!("warning: failed to restore promisc: {error}");
        }
    }
}

fn cleanup(detacher: XdpDetacher, promisc: Option<PromiscGuard>, writer: PcapNgWriter) {
    if let Err(error) = detacher.detach() {
        eprintln!("warning: failed to detach XDP during error cleanup: {error}");
    }
    if let Some(guard) = promisc {
        if let Err(error) = guard.restore() {
            eprintln!("warning: failed to restore promisc: {error}");
        }
    }
    writer.abort();
}

fn map_libbpf_error(context: &str, error: libbpf_rs::Error) -> ProbeError {
    match error.kind() {
        ErrorKind::PermissionDenied => permission(format!("{context}: {error}")),
        ErrorKind::Unsupported
        | ErrorKind::InvalidInput
        | ErrorKind::InvalidData
        | ErrorKind::AlreadyExists => interface(format!("{context}: {error}")),
        _ => internal(format!("{context}: {error}")),
    }
}

/// `bpf_object__open_mem` only parses the embedded ELF in userspace. A failure
/// here means the object itself is corrupt or unparseable (bad ELF, missing or
/// invalid section, malformed map/program definition), never that the platform
/// lacks XDP support, so it must map to `Internal`.
fn map_object_open_error(error: libbpf_rs::Error) -> ProbeError {
    internal(format!("failed to parse the embedded BPF object: {error}"))
}

/// `bpf_object__load` is the first step that talks to the kernel (map creation
/// and program load). Permission and explicit platform rejections keep their
/// own classification; other failures stay `Internal` so an artifact defect is
/// never reported as `unsupported`.
fn map_object_load_error(error: libbpf_rs::Error) -> ProbeError {
    map_libbpf_error("load BPF object", error)
}

struct Sink {
    writer: Option<PcapNgWriter>,
    count: u64,
    written: u64,
    user_drops: u64,
    offset_ns: i128,
    stop: bool,
    write_error: Option<ProbeError>,
}

impl Sink {
    fn handle(&mut self, data: &[u8]) -> bool {
        if self.stop {
            return false;
        }

        let Some(record) = parse_record(data) else {
            self.user_drops += 1;
            return true;
        };

        let timestamp = monotonic_timestamp_ns(self.offset_ns, record.ts_ns);
        let write_result = match self.writer.as_mut() {
            Some(writer) => writer.write_packet(
                timestamp,
                record.orig_len.max(record.cap_len),
                record.payload,
            ),
            None => {
                self.stop = true;
                self.write_error = Some(internal("pcapng writer is already closed"));
                return false;
            }
        };

        if let Err(error) = write_result {
            self.stop = true;
            self.write_error = Some(error);
            return false;
        }

        self.written += 1;
        if self.count > 0 && self.written >= self.count {
            self.stop = true;
            return false;
        }
        true
    }
}

struct XdpDetacher {
    fd: OwnedFd,
    ifindex: i32,
    /// Raw `XdpFlags` bits. `XdpFlags` is neither `Copy` nor `Clone`, and a
    /// field of a type that implements `Drop` cannot be moved out of `self`,
    /// so the bits are stored and rebuilt for each detach attempt.
    flags: u32,
    armed: bool,
}

impl XdpDetacher {
    fn detach(mut self) -> Result<(), ProbeError> {
        {
            let xdp = Xdp::new(self.fd.as_fd());
            let flags = XdpFlags::from_bits_retain(self.flags);
            xdp.detach(self.ifindex, flags)
                .map_err(|error| map_libbpf_error("detach XDP", error))?;
        }
        self.armed = false;
        Ok(())
    }
}

impl Drop for XdpDetacher {
    fn drop(&mut self) {
        if self.armed {
            let xdp = Xdp::new(self.fd.as_fd());
            let flags = XdpFlags::from_bits_retain(self.flags);
            if let Err(error) = xdp.detach(self.ifindex, flags) {
                eprintln!("warning: failed to detach XDP program: {error}");
            }
        }
    }
}
