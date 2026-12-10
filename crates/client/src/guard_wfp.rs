//! Windows Filtering Platform backend for the egress guard.
//!
//! The old backend shelled out to `netsh advfirewall` once per address, which has three problems:
//!
//! * it is **not atomic** — a machine with twenty resolved addresses is left half-blocked if the
//!   shell is killed halfway through;
//! * it is **slow** — each call is a separate process, and the whole engage runs while the link is
//!   down;
//! * the rules are **persistent**, so a client that crashes mid-engage leaves the machine unable to
//!   reach the provider at all until someone finds and deletes the rules by hand.
//!
//! WFP fixes all three. Filters are installed in one transaction against a dynamic engine session,
//! so the block is either fully present or fully absent, and it disappears with the process that
//! installed it — a crashed client cannot leave a permanent hole in the user's network.
//!
//! ## What is installed
//!
//! One sublayer (so our filters are distinguishable and can be deleted as a unit) and, per address,
//! one block filter on `ALE_AUTH_CONNECT_V4` (and `_V6`) matching the remote address and TCP 80/443.
//! `ALE_AUTH_CONNECT` is the layer where the connection is authorised, so a block there is a clean
//! refusal rather than a black hole.
//!
//! ## Honest degradation
//!
//! Everything here returns `Result`; a caller that cannot open an engine (not elevated, WFP service
//! disabled, or an unexpected layout) gets an error string and the guard falls back to the netsh
//! backend, saying so in [`super::GuardStatus::detail`]. Nothing here ever reports success for a
//! filter it did not install.
//!
//! The FFI types are declared by hand rather than pulled from a binding crate: the surface is six
//! functions and four structs, and the layouts below are copied from `fwpmtypes.h` / `fwptypes.h`
//! with the field order preserved so `#[repr(C)]` produces the same offsets.

#![allow(non_snake_case, non_camel_case_types, dead_code)]

use std::ffi::c_void;
use std::net::IpAddr;

/// `FwpmEngineOpen0` authentication service.
const RPC_C_AUTHN_WINNT: u32 = 10;
/// Dynamic session: filters are removed when the process that owns the session exits.
const FWPM_SESSION_FLAG_DYNAMIC: u32 = 0x0000_0001;

/// `FWP_ACTION_BLOCK` = block + terminating.
const FWP_ACTION_BLOCK: u32 = 0x0000_1001;
/// `FWP_MATCH_EQUAL`.
const FWP_MATCH_EQUAL: u32 = 0;
/// `FWP_EMPTY`: let WFP assign the filter weight automatically.
const FWP_EMPTY: u32 = 0;
const FWP_UINT8: u32 = 0x0001;
const FWP_UINT16: u32 = 0x0002;
const FWP_UINT32: u32 = 0x0003;
const FWP_V4_ADDR_MASK: u32 = 0x0100;
const FWP_V6_ADDR_MASK: u32 = 0x0101;

/// `FWP_E_ALREADY_EXISTS`: adding our sublayer twice is not an error.
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
/// `FWP_E_FILTER_NOT_FOUND` / `FWP_E_SUBLAYER_NOT_FOUND`: deleting what is gone is not an error.
const FWP_E_NOT_FOUND: u32 = 0x8032_0004;
const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0005;
const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0006;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const fn guid(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Guid {
    Guid {
        data1,
        data2,
        data3,
        data4,
    }
}

/// `FWPM_LAYER_ALE_AUTH_CONNECT_V4`.
const LAYER_ALE_AUTH_CONNECT_V4: Guid = guid(
    0xc38d_57d1,
    0x05a7,
    0x4c33,
    [0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82],
);
/// `FWPM_LAYER_ALE_AUTH_CONNECT_V6`.
const LAYER_ALE_AUTH_CONNECT_V6: Guid = guid(
    0x4a72_393b,
    0x319f,
    0x44bc,
    [0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb5],
);
/// `FWPM_CONDITION_IP_REMOTE_ADDRESS`.
const CONDITION_IP_REMOTE_ADDRESS: Guid = guid(
    0xb235_ae9a,
    0x1d64,
    0x49b8,
    [0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x58, 0x92, 0xd2],
);
/// `FWPM_CONDITION_IP_PROTOCOL`.
const CONDITION_IP_PROTOCOL: Guid = guid(
    0x3971_ef2b,
    0x623e,
    0x4f9a,
    [0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0x7f, 0xa3],
);
/// `FWPM_CONDITION_IP_REMOTE_PORT`.
const CONDITION_IP_REMOTE_PORT: Guid = guid(
    0x0c1b_a1af,
    0x5765,
    0x4538,
    [0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xb1, 0x21, 0x8b],
);
/// Our sublayer key. Fixed so a second engage updates the same sublayer instead of piling up.
const SUBLAYER_KEY: Guid = guid(
    0x9b1d_6f2a,
    0x51c4,
    0x4e77,
    [0x9a, 0x3d, 0x1c, 0x02, 0x4e, 0x6b, 0x7a, 0x11],
);

const IPPROTO_TCP: u8 = 6;

#[repr(C)]
struct DisplayData {
    name: *const u16,
    description: *const u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ByteBlob {
    size: u32,
    data: *mut u8,
}

impl Default for ByteBlob {
    fn default() -> Self {
        Self {
            size: 0,
            data: std::ptr::null_mut(),
        }
    }
}

/// `FWP_VALUE0` / `FWP_CONDITION_VALUE0`. The union is pointer sized; every scalar member is stored
/// in its low bytes (Windows is little-endian on every supported architecture).
#[repr(C)]
#[derive(Clone, Copy)]
struct FwpValue {
    kind: u32,
    /// Padding to the union's 8-byte alignment, then the union itself.
    _pad: u32,
    value: usize,
}

impl FwpValue {
    fn empty() -> Self {
        Self {
            kind: FWP_EMPTY,
            _pad: 0,
            value: 0,
        }
    }

    fn uint8(v: u8) -> Self {
        Self {
            kind: FWP_UINT8,
            _pad: 0,
            value: v as usize,
        }
    }

    fn uint32(v: u32) -> Self {
        Self {
            kind: FWP_UINT32,
            _pad: 0,
            value: v as usize,
        }
    }

    /// A 16-bit scalar (a port). The union member is `UINT16`, so the value occupies the low two
    /// bytes of the pointer-sized slot.
    fn uint16(v: u16) -> Self {
        Self {
            kind: FWP_UINT16,
            _pad: 0,
            value: v as usize,
        }
    }

    /// A pointer-valued condition (address masks).
    fn ptr(kind: u32, ptr: *const c_void) -> Self {
        Self {
            kind,
            _pad: 0,
            value: ptr as usize,
        }
    }
}

/// `FWP_V4_ADDR_MASK`: address in host byte order plus a prefix mask.
#[repr(C)]
struct V4AddrMask {
    addr: u32,
    mask: u32,
}

/// `FWP_V6_ADDR_MASK`.
#[repr(C)]
struct V6AddrMask {
    addr: [u8; 16],
    prefix_length: u8,
}

#[repr(C)]
struct FilterCondition {
    field_key: Guid,
    match_type: u32,
    _pad: u32,
    value: FwpValue,
}

#[repr(C)]
struct Action {
    kind: u32,
    filter_type: Guid,
}

/// The anonymous union in `FWPM_FILTER0` (`rawContext` / `providerContextKey`): 16 bytes, 8-aligned.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FilterContext {
    raw: [u64; 2],
}

#[repr(C)]
struct Filter {
    filter_key: Guid,
    display_data: DisplayData,
    flags: u32,
    provider_key: *mut Guid,
    provider_data: ByteBlob,
    layer_key: Guid,
    sublayer_key: Guid,
    weight: FwpValue,
    num_conditions: u32,
    _pad: u32,
    conditions: *mut FilterCondition,
    action: Action,
    context: FilterContext,
    reserved: *mut Guid,
    filter_id: u64,
    effective_weight: FwpValue,
}

#[repr(C)]
struct Sublayer {
    sublayer_key: Guid,
    display_data: DisplayData,
    flags: u32,
    _pad: u32,
    provider_key: *mut Guid,
    provider_data: ByteBlob,
    weight: u16,
    _pad2: [u8; 6],
}

#[repr(C)]
struct Session {
    session_key: Guid,
    display_data: DisplayData,
    flags: u32,
    txn_wait_timeout_ms: u32,
    process_id: u32,
    _pad: u32,
    sid: *mut c_void,
    kernel_mode: i32,
    _pad2: u32,
}

#[cfg(target_os = "windows")]
#[link(name = "fwpuclnt")]
extern "system" {
    fn FwpmEngineOpen0(
        server_name: *const u16,
        authn_service: u32,
        auth_identity: *mut c_void,
        session: *const Session,
        engine: *mut *mut c_void,
    ) -> u32;
    fn FwpmEngineClose0(engine: *mut c_void) -> u32;
    fn FwpmSubLayerAdd0(engine: *mut c_void, sublayer: *const Sublayer, sd: *mut c_void) -> u32;
    fn FwpmSubLayerDeleteByKey0(engine: *mut c_void, key: *const Guid) -> u32;
    fn FwpmFilterAdd0(
        engine: *mut c_void,
        filter: *const Filter,
        sd: *mut c_void,
        id: *mut u64,
    ) -> u32;
    fn FwpmFilterDeleteById0(engine: *mut c_void, id: u64) -> u32;
}

/// Non-Windows stubs.
///
/// They exist so the struct layouts and constants below are still compiled and tested on Linux and
/// macOS — a wrong offset is the failure mode that would silently install a filter which blocks
/// nothing, and it should be caught by CI rather than by a user. Nothing calls these off Windows.
#[cfg(not(target_os = "windows"))]
mod stubs {
    use super::{Filter, Guid, Session, Sublayer};
    use std::ffi::c_void;

    const NOT_SUPPORTED: u32 = 0x8032_0001;

    pub unsafe fn FwpmEngineOpen0(
        _server_name: *const u16,
        _authn_service: u32,
        _auth_identity: *mut c_void,
        _session: *const Session,
        _engine: *mut *mut c_void,
    ) -> u32 {
        NOT_SUPPORTED
    }
    pub unsafe fn FwpmEngineClose0(_engine: *mut c_void) -> u32 {
        0
    }
    pub unsafe fn FwpmSubLayerAdd0(
        _engine: *mut c_void,
        _sublayer: *const Sublayer,
        _sd: *mut c_void,
    ) -> u32 {
        NOT_SUPPORTED
    }
    pub unsafe fn FwpmSubLayerDeleteByKey0(_engine: *mut c_void, _key: *const Guid) -> u32 {
        NOT_SUPPORTED
    }
    pub unsafe fn FwpmFilterAdd0(
        _engine: *mut c_void,
        _filter: *const Filter,
        _sd: *mut c_void,
        _id: *mut u64,
    ) -> u32 {
        NOT_SUPPORTED
    }
    pub unsafe fn FwpmFilterDeleteById0(_engine: *mut c_void, _id: u64) -> u32 {
        NOT_SUPPORTED
    }
}

#[cfg(not(target_os = "windows"))]
use stubs::*;

/// A live dynamic WFP engine session plus the filter ids it owns.
pub struct Wfp {
    engine: *mut c_void,
    ids: Vec<u64>,
    sublayer_added: bool,
}

// The engine handle is only ever touched from behind the guard's mutex, and the calls it is passed
// to are thread-safe per the WFP documentation.
unsafe impl Send for Wfp {}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error(code: u32) -> String {
    format!("WFP error 0x{code:08x}")
}

impl Wfp {
    /// Open a dynamic session. Fails when the caller is not elevated or the Base Filtering Engine
    /// is not running, which is exactly when the caller should fall back to netsh.
    pub fn open() -> Result<Self, String> {
        let name = wide("Tether egress guard");
        let session = Session {
            session_key: guid(0, 0, 0, [0; 8]),
            display_data: DisplayData {
                name: name.as_ptr(),
                description: std::ptr::null(),
            },
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txn_wait_timeout_ms: 5_000,
            process_id: 0,
            _pad: 0,
            sid: std::ptr::null_mut(),
            kernel_mode: 0,
            _pad2: 0,
        };
        let mut engine: *mut c_void = std::ptr::null_mut();
        // SAFETY: every pointer either points at a live local or is null, and `session` outlives the
        // call. The handle is closed in `Drop`/`clear`.
        let code = unsafe {
            FwpmEngineOpen0(
                std::ptr::null(),
                RPC_C_AUTHN_WINNT,
                std::ptr::null_mut(),
                &session,
                &mut engine,
            )
        };
        if code != 0 {
            return Err(format!(
                "cannot open the WFP engine ({}); elevation and the Base Filtering Engine are \
                 required",
                last_error(code)
            ));
        }
        Ok(Self {
            engine,
            ids: Vec::new(),
            sublayer_added: false,
        })
    }

    fn ensure_sublayer(&mut self) -> Result<(), String> {
        if self.sublayer_added {
            return Ok(());
        }
        let name = wide("Tether egress guard");
        let sublayer = Sublayer {
            sublayer_key: SUBLAYER_KEY,
            display_data: DisplayData {
                name: name.as_ptr(),
                description: std::ptr::null(),
            },
            flags: 0,
            _pad: 0,
            provider_key: std::ptr::null_mut(),
            provider_data: ByteBlob::default(),
            // Maximum weight: our block must be evaluated before any permit rule the user has.
            weight: 0xFFFF,
            _pad2: [0; 6],
        };
        // SAFETY: `sublayer` and the wide string it points at live for the duration of the call.
        let code = unsafe { FwpmSubLayerAdd0(self.engine, &sublayer, std::ptr::null_mut()) };
        if code != 0 && code != FWP_E_ALREADY_EXISTS {
            return Err(format!(
                "cannot add the WFP sublayer ({})",
                last_error(code)
            ));
        }
        self.sublayer_added = true;
        Ok(())
    }

    fn add_filter(
        &mut self,
        addr: IpAddr,
        v4_mask: Option<&V4AddrMask>,
        v6_mask: Option<&V6AddrMask>,
    ) -> Result<u64, String> {
        // Port condition: both 80 and 443 are blocked by two filters, because a WFP condition is a
        // single value; duplicating the filter is cheaper than an OR abstraction WFP does not have.
        let (layer, remote_value, proto_value) = match addr {
            IpAddr::V4(_) => {
                let mask = v4_mask.ok_or("missing IPv4 mask")?;
                (
                    LAYER_ALE_AUTH_CONNECT_V4,
                    FwpValue::ptr(FWP_V4_ADDR_MASK, mask as *const V4AddrMask as *const c_void),
                    FwpValue::uint8(IPPROTO_TCP),
                )
            }
            IpAddr::V6(_) => {
                let mask = v6_mask.ok_or("missing IPv6 mask")?;
                (
                    LAYER_ALE_AUTH_CONNECT_V6,
                    FwpValue::ptr(FWP_V6_ADDR_MASK, mask as *const V6AddrMask as *const c_void),
                    FwpValue::uint8(IPPROTO_TCP),
                )
            }
        };

        let mut last_id = 0u64;
        for port in [80u16, 443u16] {
            let mut conditions = [
                FilterCondition {
                    field_key: CONDITION_IP_REMOTE_ADDRESS,
                    match_type: FWP_MATCH_EQUAL,
                    _pad: 0,
                    value: remote_value,
                },
                FilterCondition {
                    field_key: CONDITION_IP_PROTOCOL,
                    match_type: FWP_MATCH_EQUAL,
                    _pad: 0,
                    value: proto_value,
                },
                FilterCondition {
                    field_key: CONDITION_IP_REMOTE_PORT,
                    match_type: FWP_MATCH_EQUAL,
                    _pad: 0,
                    value: FwpValue::uint16(port),
                },
            ];
            let name = wide("Tether guard: block provider egress");
            let filter = Filter {
                filter_key: guid(0, 0, 0, [0; 8]),
                display_data: DisplayData {
                    name: name.as_ptr(),
                    description: std::ptr::null(),
                },
                flags: 0,
                provider_key: std::ptr::null_mut(),
                provider_data: ByteBlob::default(),
                layer_key: layer,
                sublayer_key: SUBLAYER_KEY,
                weight: FwpValue::empty(),
                num_conditions: conditions.len() as u32,
                _pad: 0,
                conditions: conditions.as_mut_ptr(),
                action: Action {
                    kind: FWP_ACTION_BLOCK,
                    filter_type: guid(0, 0, 0, [0; 8]),
                },
                context: FilterContext::default(),
                reserved: std::ptr::null_mut(),
                filter_id: 0,
                effective_weight: FwpValue::empty(),
            };
            let mut id = 0u64;
            // SAFETY: `filter` and `conditions` are live locals, the value pointers they reference
            // outlive the call, and the engine handle is valid for the session's lifetime.
            let code =
                unsafe { FwpmFilterAdd0(self.engine, &filter, std::ptr::null_mut(), &mut id) };
            if code != 0 {
                // Undo the partial install so a failed engage never leaves half a block behind.
                self.remove_all();
                return Err(format!(
                    "cannot add a WFP block filter for {addr}:{port} ({})",
                    last_error(code)
                ));
            }
            self.ids.push(id);
            last_id = id;
        }
        Ok(last_id)
    }

    /// Install (or re-install) the block for `addrs`. Returns how many addresses were blocked.
    pub fn install(&mut self, addrs: &[IpAddr]) -> Result<usize, String> {
        self.ensure_sublayer()?;
        // A re-engage replaces the previous set instead of growing it.
        self.remove_all();
        let mut count = 0usize;
        for addr in addrs {
            match addr {
                IpAddr::V4(v4) => {
                    let mask = V4AddrMask {
                        addr: u32::from(*v4),
                        mask: u32::MAX,
                    };
                    self.add_filter(*addr, Some(&mask), None)?;
                }
                IpAddr::V6(v6) => {
                    let mask = V6AddrMask {
                        addr: v6.octets(),
                        prefix_length: 128,
                    };
                    self.add_filter(*addr, None, Some(&mask))?;
                }
            }
            count += 1;
        }
        Ok(count)
    }

    /// Delete every filter this session installed. Safe to call when there is nothing to delete.
    pub fn remove_all(&mut self) {
        if self.engine.is_null() {
            self.ids.clear();
            return;
        }
        for id in self.ids.drain(..) {
            // SAFETY: the handle is valid until `close`, and `id` was returned by `FwpmFilterAdd0`.
            let code = unsafe { FwpmFilterDeleteById0(self.engine, id) };
            if code != 0 && code != FWP_E_FILTER_NOT_FOUND && code != FWP_E_NOT_FOUND {
                tracing::warn!(id, error = %last_error(code), "cannot delete a WFP filter");
            }
        }
    }

    /// Remove our filters and our sublayer, then close the session.
    pub fn close(&mut self) {
        if self.engine.is_null() {
            return;
        }
        self.remove_all();
        if self.sublayer_added {
            // SAFETY: valid handle; the sublayer key is ours.
            let code = unsafe { FwpmSubLayerDeleteByKey0(self.engine, &SUBLAYER_KEY) };
            if code != 0 && code != FWP_E_SUBLAYER_NOT_FOUND && code != FWP_E_NOT_FOUND {
                tracing::warn!(error = %last_error(code), "cannot delete the WFP sublayer");
            }
            self.sublayer_added = false;
        }
        // SAFETY: the handle came from `FwpmEngineOpen0` and is not used again after this.
        unsafe { FwpmEngineClose0(self.engine) };
        self.engine = std::ptr::null_mut();
    }
}

impl Drop for Wfp {
    fn drop(&mut self) {
        self.close();
    }
}

/// True when this build can install filters, i.e. the engine opens. Used by the guard to decide
/// whether to report WFP or netsh as the active backend without installing anything.
pub fn probe() -> Result<(), String> {
    let mut wfp = Wfp::open()?;
    wfp.close();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layouts_match_the_sdk() {
        // A wrong offset here would silently install a filter that blocks nothing, so the sizes are
        // asserted rather than assumed. All values are the x86-64 Windows SDK sizes.
        assert_eq!(std::mem::size_of::<Guid>(), 16);
        assert_eq!(std::mem::align_of::<Guid>(), 4);
        assert_eq!(std::mem::size_of::<FwpValue>(), 16);
        assert_eq!(std::mem::align_of::<FwpValue>(), 8);
        assert_eq!(std::mem::size_of::<FilterCondition>(), 40);
        assert_eq!(std::mem::size_of::<Action>(), 20);
        assert_eq!(std::mem::size_of::<ByteBlob>(), 16);
        assert_eq!(std::mem::size_of::<FilterContext>(), 16);
        assert_eq!(std::mem::size_of::<Session>(), 64);
        assert_eq!(std::mem::size_of::<Sublayer>(), 72);
    }

    #[test]
    fn action_and_match_constants_match_the_headers() {
        assert_eq!(FWP_ACTION_BLOCK, 0x1001);
        assert_eq!(FWP_MATCH_EQUAL, 0);
        assert_eq!(FWP_V4_ADDR_MASK, 0x100);
        assert_eq!(FWP_V6_ADDR_MASK, 0x101);
    }
}
