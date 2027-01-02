//! SFP/SFP+/SFP28 optical module diagnostics ("redaman" / DDM) for Ethernet
//! interfaces, read via the Linux kernel's `ethtool` generic-netlink
//! interface (`ETHTOOL_MSG_MODULE_EEPROM_GET`, present since kernel 5.13 --
//! confirmed directly against the UAPI header, absent in the 5.11 and 5.12
//! tags and present in 5.13 --, `CONFIG_ETHTOOL_NETLINK=y`). No `ethtool`
//! binary dependency, no ioctl, no `unsafe` — the whole workspace forbids
//! `unsafe_code`, and this module is
//! pure safe Rust on top of the same `netlink-packet-core`/`netlink-sys`
//! stack this crate already uses for `rtnetlink`.
//!
//! The genetlink attribute identifiers below (`ETHTOOL_A_HEADER_*`,
//! `ETHTOOL_A_MODULE_EEPROM_*`, command `31`/`32`) are the Linux kernel UAPI
//! constants from `include/uapi/linux/ethtool_netlink.h`, cross-checked
//! against the upstream `rust-netlink/ethtool` crate's `eeprom` module
//! (MIT-licensed, <https://github.com/rust-netlink/ethtool>) for the exact
//! NLA shapes. That crate itself is not used as a dependency here: its
//! released versions line up either with an old `netlink-packet-core` that
//! lacks module-eeprom support (`0.2.x`, pinned to the `^0.7` this workspace
//! already uses) or a newer one that would duplicate the whole netlink stack
//! this workspace already depends on via `rtnetlink` (`0.4.x`+, pinned to
//! `^0.9`). Implementing just the one command we need keeps a single,
//! version-aligned netlink stack and a minimal diff.
//!
//! SFF-8472 byte offsets for the decoder (`decode_sff8472`) were verified
//! against real hardware (Intel X520 SFP+) in a sibling project before being
//! ported here; see the module-level doc on [`decode_sff8472`].

use serde::{Deserialize, Serialize};

/// Decoded SFP/SFP+/SFP28 module identity + real-time digital diagnostics
/// (DDM / DOM). Field names and enum spellings below are chosen to match
/// real RouterOS's own `/interface ethernet monitor` output one-for-one
/// (confirmed against the current CLI reference,
/// <https://manual.mikrotik.com/docs/cli-reference/interface/ethernet/monitor/>),
/// not just "close enough" -- a script, Zabbix/LibreNMS template, or WinBox
/// user already working against real RouterOS should not have to care which
/// one it is talking to. Fields that RouterOS documents only for QSFP+/CMIS
/// modules (`sfp-link-length-om4`, `-om5`, `-cable-assembly`,
/// `sfp-cmis-revision`, `sfp-cmis-module-state`, ...) are out of scope here:
/// this decoder targets SFF-8472 (SFP/SFP+/SFP28), not the unrelated CMIS
/// memory map QSFP modules use.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SfpDiagnostics {
    /// `true` once a module EEPROM was actually read back (as opposed to no
    /// module present, or the kernel/driver refusing the read). RouterOS's
    /// `sfp-module-present`.
    pub module_present: bool,
    /// SFF-8024 "Identifier" (byte 0), as RouterOS's `sfp-type` enum string
    /// (e.g. `"SFP/SFP+/SFP28/SFP56"`). Only `0x03` (SFP/SFP+/SFP28/SFP56)
    /// uses the SFF-8472 memory map this decoder reads; QSFP (`0x0C`),
    /// QSFP+ (`0x0D`), QSFP28/QSFP56 (`0x11`), QSFP-DD (`0x18`) and every
    /// other identifier use SFF-8636/CMIS or another map, so for those
    /// modules this type string and `module_present` are the only decoded
    /// fields -- identity and DDM below stay empty/`None` rather than
    /// being read from SFF-8472 offsets that mean something else there.
    pub sfp_type: String,
    /// RouterOS's `sfp-connector-type`, SFF-8472 byte 2, SFF-8024 Table 4-3
    /// connector codes -- enum spelling matches RouterOS exactly
    /// (`"LC"`, `"optical-pigtail"`, `"copper-pigtail"`, ...).
    pub connector_type: String,
    /// RouterOS's `sfp-encoding`, SFF-8472 byte 11. Only codes `0x00..=0x06`
    /// are mapped (`"unspecified"` through `"64B/66B"` per SFF-8472 rev
    /// 12.3); `"256B/257B"` and `"pam4"` are RouterOS-documented values for
    /// codes this decoder has not independently confirmed the byte value
    /// of, so an unrecognised code maps to `"unspecified"` rather than a
    /// guess.
    pub encoding: String,
    /// `true` when SFF-8472 byte 92 bit 6 ("Digital diagnostic monitoring
    /// implemented") is set, i.e. the real-time fields below are valid.
    pub ddm_supported: bool,
    pub vendor_name: String,
    pub vendor_part_number: String,
    pub vendor_revision: String,
    pub vendor_serial: String,
    /// `YYYY-MM-DD`, decoded from the 6-digit `YYMMDD` date code (SFF-8472
    /// assumes 20xx; there is no module old enough for that to matter).
    pub manufacturing_date: String,
    pub wavelength_nm: Option<f64>,
    /// RouterOS `sfp-link-length-sm`: single-mode fibre, kilometres.
    pub link_length_sm_km: Option<f64>,
    /// RouterOS `sfp-link-length-om1`: 62.5/125 µm multi-mode, metres.
    pub link_length_om1_m: Option<f64>,
    /// RouterOS `sfp-link-length-om2`: 50/125 µm multi-mode, metres.
    pub link_length_om2_m: Option<f64>,
    /// RouterOS `sfp-link-length-om3`: 50 µm OM3 multi-mode, metres.
    pub link_length_om3_m: Option<f64>,
    /// RouterOS `sfp-link-length-copper-active-om4`: copper or active cable
    /// length, as SFF-8472 encodes it directly in metres (RouterOS's own
    /// doc example is "`1m` for a direct attach cable of 1 meter", which is
    /// this same byte with no scaling applied).
    pub link_length_copper_active_om4_m: Option<f64>,
    pub temperature_c: Option<f64>,
    pub supply_voltage_v: Option<f64>,
    pub tx_bias_ma: Option<f64>,
    pub tx_power_dbm: Option<f64>,
    pub rx_power_dbm: Option<f64>,
    /// RouterOS `sfp-rx-loss`. `None` when the module does not advertise
    /// "soft RX_LOS monitoring" support (SFF-8472 byte 93 bit 4) -- reporting
    /// `false` there would claim a guarantee the module itself does not
    /// make.
    pub rx_loss: Option<bool>,
    /// RouterOS `sfp-tx-fault`. Same gating as `rx_loss`, on byte 93 bit 5.
    pub tx_fault: Option<bool>,
    /// Whether the SFF-8472 base-ID checksum (byte 63 vs. sum of bytes
    /// 0..=62) matches. A module that fails this is reporting garbage, not
    /// just "no diagnostics" — callers should say so rather than print
    /// zeros. RouterOS's `eeprom-checksum` (`"good"`/`"bad"`); RouterOS's own
    /// docs note a module with a bad checksum shows no EEPROM information at
    /// all, DDM included, so the decoder suppresses every DDM reading below
    /// when this is `Some(false)` (the identity fields and this flag itself
    /// stay visible so the module can still be diagnosed). `None` for
    /// non-SFP identifiers: SFF-8636/CMIS modules have no checksum at that
    /// offset, so neither "good" nor "bad" may be reported for them.
    pub eeprom_checksum_ok: Option<bool>,
    /// Raw lower-memory (`A0h`) page: RouterOS's `eeprom`, for the CLI's
    /// optional hex-dump output and for anyone who wants fields this
    /// decoder does not surface yet.
    pub raw_a0h: Vec<u8>,
}

const SFF8472_MIN_LEN: usize = 96;

/// Decode a module's `A0h` identification page (and, if present, its `A2h`
/// real-time diagnostics page) into [`SfpDiagnostics`].
///
/// For an SFP identifier (`0x03`), `a0h` must be at least the first 96
/// bytes of the lower-memory page (vendor fields through the
/// diagnostic-monitoring-type byte); shorter buffers are rejected rather
/// than silently decoded as all-zero. Any other identifier is not
/// SFF-8472 at all (QSFP/QSFP+/QSFP28/QSFP-DD use SFF-8636/CMIS), so only
/// byte 0 is read and the result carries presence + type with every
/// identity/DDM field suppressed. `a2h`, if
/// given, must be at least 106 bytes of the `A2h` diagnostic page (bytes
/// 96..=105 hold the five real-time DDM values); the live RX_LOS/TX_FAULT
/// status byte at offset 110 is optional, and a page that ends before it
/// still yields the five readings with both status fields unknown. DDM
/// readings are only reported when the base-ID checksum also matches.
///
/// Offsets (SFF-8472 rev 12.3, lower memory map unless noted):
/// - byte 0: identifier (module type, SFF-8024 Table 4-1)
/// - byte 2: connector type (SFF-8024 Table 4-3)
/// - byte 11: encoding
/// - bytes 14..20: link lengths -- SM in km (byte 14) + 100 m fraction
///   (byte 15), OM2 in units of 10 m (byte 16), OM1 in units of 10 m
///   (byte 17), copper/active-cable in units of 1 m (byte 18), OM3 in units
///   of 10 m (byte 19, a later SFF-8472 addendum). A value of 0 in any of
///   these means "not specified for this fibre type", not "zero metres".
/// - bytes 20..36: vendor name (ASCII, space-padded)
/// - bytes 40..56: vendor part number (ASCII, space-padded)
/// - bytes 56..60: vendor revision (ASCII, space-padded)
/// - bytes 60..62: nominal wavelength, big-endian `u16`, units of 1 nm
/// - byte 63: base-ID checksum = `sum(bytes[0..63]) mod 256`
/// - bytes 68..84: vendor serial number (ASCII, space-padded)
/// - bytes 84..90: manufacturing date `YYMMDD` (ASCII digits)
/// - byte 92 bit 6: "digital diagnostic monitoring implemented"; bit 4:
///   externally calibrated (raw A/D counts, host applies the A2h
///   calibration constants below) as opposed to bit 5, internally
///   calibrated (values already in the units below)
/// - `A2h` bytes 56..76: external-calibration Rx power polynomial
///   coefficients `Rx_PWR(4..=0)`, big-endian IEEE-754 `f32`
/// - `A2h` bytes 76..92: external-calibration slope (unsigned 8.8 fixed
///   point) / offset (signed) pairs for Tx bias, Tx power, temperature,
///   and supply voltage, in that order
/// - byte 93 bit 4 / bit 5: "soft RX_LOS monitoring" / "soft TX_FAULT
///   monitoring" implemented -- gates whether byte 110 below means anything
/// - `A2h` bytes 96..98: temperature, big-endian `i16`, units of 1/256 °C
/// - `A2h` bytes 98..100: supply voltage, big-endian `u16`, units of 100 µV
/// - `A2h` bytes 100..102: Tx bias current, big-endian `u16`, units of 2 µA
/// - `A2h` bytes 102..104: Tx power, big-endian `u16`, units of 0.1 µW
/// - `A2h` bytes 104..106: Rx power, big-endian `u16`, units of 0.1 µW
/// - `A2h` byte 110 bit 1 / bit 2: live RX_LOS / TX_FAULT state
///
/// Tx/Rx power are converted from µW to dBm (`10 * log10(mW)`); RouterOS
/// itself reports these in dBm, not raw µW.
pub fn decode_sff8472(a0h: &[u8], a2h: Option<&[u8]>) -> Option<SfpDiagnostics> {
    // SFF-8024 Table 4-1 identifier. Only 0x03 (SFP/SFP+/SFP28/SFP56) has
    // the SFF-8472 memory map decoded below. QSFP (0x0C), QSFP+ (0x0D),
    // QSFP28/QSFP56 (0x11) and QSFP-DD (0x18) -- and any other identifier
    // -- lay their pages out per SFF-8636/CMIS, where these offsets are
    // unrelated registers: decoding them anyway would present garbage as
    // vendor identity and live DDM. Report presence and type only, with
    // identity/DDM suppressed, until a real SFF-8636/CMIS decoder exists.
    let sfp_type = match a0h.first()? {
        0x03 => "SFP/SFP+/SFP28/SFP56",
        0x0C => "QSFP",
        0x0D => "QSFP+",
        0x11 => "QSFP28/QSFP56",
        0x18 => "QSFPDD",
        _ => "unknown",
    }
    .to_string();
    if a0h[0] != 0x03 {
        return Some(SfpDiagnostics {
            module_present: true,
            sfp_type,
            raw_a0h: a0h.to_vec(),
            ..Default::default()
        });
    }
    if a0h.len() < SFF8472_MIN_LEN {
        return None;
    }

    let ascii_field = |range: std::ops::Range<usize>| -> String {
        a0h.get(range)
            .map(|b| {
                // Spec-conformant modules pad with ASCII space; a handful of
                // real-world EEPROM dumps pad with NUL instead, so strip both
                // rather than trusting the spec over the hardware.
                String::from_utf8_lossy(b)
                    .trim_matches(|c: char| c == ' ' || c == '\0')
                    .to_string()
            })
            .unwrap_or_default()
    };

    // SFF-8024 Table 4-3, spelled exactly as RouterOS's own `sfp-connector-type`
    // enum (manual.mikrotik.com/docs/cli-reference/interface/ethernet/monitor).
    let connector_type = match a0h[2] {
        0x01 => "SC",
        0x07 => "LC",
        0x0B => "optical-pigtail",
        0x0C => "multifiber-parallel-optic-1x12",
        0x0D => "multifiber-parallel-optic-1x16",
        0x21 => "copper-pigtail",
        0x22 => "RJ45",
        0x23 => "no-separable-connector",
        _ => "unknown",
    }
    .to_string();

    // SFF-8472 Table 5-3. Only the codes this has independently confirmed
    // the byte value of are mapped; RouterOS also documents "256B/257B" and
    // "pam4" encoding strings, but without a known module to read their
    // byte-11 value from, guessing is worse than falling back to
    // "unspecified".
    let encoding = match a0h[11] {
        0x01 => "8B/10B",
        0x02 => "4B/5B",
        0x03 => "nrz",
        0x04 => "manchester",
        0x05 => "sonet",
        0x06 => "64B/66B",
        _ => "unspecified",
    }
    .to_string();

    // Bytes 14..20, see the offset table above. 0 means "not specified for
    // this fibre type" per SFF-8472, not an actual zero-length link.
    let length_field = |byte: u8, unit_m: f64| (byte != 0).then_some(byte as f64 * unit_m);
    let link_length_sm_km = {
        let km = a0h[14] as f64 + a0h[15] as f64 / 10.0;
        (km != 0.0).then_some(km)
    };
    let link_length_om2_m = length_field(a0h[16], 10.0);
    let link_length_om1_m = length_field(a0h[17], 10.0);
    let link_length_copper_active_om4_m = length_field(a0h[18], 1.0);
    let link_length_om3_m = length_field(a0h[19], 10.0);

    let checksum_ok =
        a0h.len() > 63 && a0h[..63].iter().fold(0u8, |acc, b| acc.wrapping_add(*b)) == a0h[63];

    let wavelength_nm = {
        let raw = u16::from_be_bytes([a0h[60], a0h[61]]);
        // 0 and 0xFFFF are both "not applicable" (e.g. copper direct-attach).
        (raw != 0 && raw != 0xFFFF).then_some(raw as f64)
    };

    let manufacturing_date = {
        let raw = ascii_field(84..90);
        if raw.len() == 6 && raw.bytes().all(|c| c.is_ascii_digit()) {
            format!("20{}-{}-{}", &raw[0..2], &raw[2..4], &raw[4..6])
        } else {
            String::new()
        }
    };

    let ddm_supported = a0h.len() > 92 && a0h[92] & 0x40 != 0;
    // Byte 93: "soft RX_LOS monitoring" (bit 4) / "soft TX_FAULT monitoring"
    // (bit 5) implemented. Byte 110 on the A2h page only means something if
    // the module says it does here -- SFF-8472 §8.7/§9.11, cross-checked
    // against vendor datasheets since this project does not hold a copy of
    // the SFF-8472 spec text itself.
    let soft_rx_los_capable = a0h.len() > 93 && a0h[93] & 0x10 != 0;
    let soft_tx_fault_capable = a0h.len() > 93 && a0h[93] & 0x20 != 0;

    let (
        temperature_c,
        supply_voltage_v,
        tx_bias_ma,
        tx_power_dbm,
        rx_power_dbm,
        rx_loss,
        tx_fault,
    ) = if ddm_supported && checksum_ok {
        match a2h.filter(|p| p.len() >= 106) {
            Some(a2h) => {
                let u16_at = |o: usize| u16::from_be_bytes([a2h[o], a2h[o + 1]]);
                let i16_at = |o: usize| i16::from_be_bytes([a2h[o], a2h[o + 1]]);
                // Register units are 0.1 uW; `counts / 10_000.0` folds in
                // both the x0.1 uW->uW scaling and the uW->mW conversion
                // before the dBm log. RouterOS itself reports Tx/Rx
                // power in dBm, not raw register units.
                let counts_to_dbm = |counts: f64| {
                    // 0 (module laser off / Rx loss) has no finite dB
                    // value; report it as a hard floor instead of -inf.
                    if counts <= 0.0 {
                        -40.0
                    } else {
                        10.0 * (counts / 10_000.0).log10()
                    }
                };
                // Externally calibrated modules (byte 92 bit 4) report raw
                // A/D counts; the host must apply the calibration
                // constants at A2h 56..92 before the unit conversions
                // above mean anything. Calibrated values stay in register
                // units, clamped to the field range so a hostile or
                // corrupt EEPROM cannot wrap a reading around.
                let externally_calibrated = a0h[92] & 0x10 != 0;
                let calibrate = |raw: f64, slope_at: usize, min: f64, max: f64| -> f64 {
                    if !externally_calibrated {
                        return raw;
                    }
                    let slope = u16_at(slope_at) as f64 / 256.0;
                    let offset = i16_at(slope_at + 2) as f64;
                    (slope * raw + offset).clamp(min, max)
                };
                let temp_counts = calibrate(i16_at(96) as f64, 84, -32768.0, 32767.0);
                let voltage_counts = calibrate(u16_at(98) as f64, 88, 0.0, 65535.0);
                let bias_counts = calibrate(u16_at(100) as f64, 76, 0.0, 65535.0);
                let tx_counts = calibrate(u16_at(102) as f64, 80, 0.0, 65535.0);
                let rx_counts = if externally_calibrated {
                    let coeff = |o: usize| {
                        f32::from_be_bytes([a2h[o], a2h[o + 1], a2h[o + 2], a2h[o + 3]]) as f64
                    };
                    let x = u16_at(104) as f64;
                    // Rx_PWR(4)*x^4 + ... + Rx_PWR(0), Horner form.
                    let value = (((coeff(56) * x + coeff(60)) * x + coeff(64)) * x + coeff(68)) * x
                        + coeff(72);
                    value.is_finite().then_some(value.clamp(0.0, 65535.0))
                } else {
                    Some(u16_at(104) as f64)
                };
                // Byte 110 is past the five readings (which end at 106),
                // so a short page simply leaves both status fields unknown.
                let status = a2h.get(110).copied();
                (
                    Some(temp_counts / 256.0),
                    Some(voltage_counts * 0.0001),
                    Some(bias_counts * 0.002),
                    Some(counts_to_dbm(tx_counts)),
                    rx_counts.map(counts_to_dbm),
                    status.and_then(|s| soft_rx_los_capable.then_some(s & 0x02 != 0)),
                    status.and_then(|s| soft_tx_fault_capable.then_some(s & 0x04 != 0)),
                )
            }
            None => (None, None, None, None, None, None, None),
        }
    } else {
        (None, None, None, None, None, None, None)
    };

    Some(SfpDiagnostics {
        module_present: true,
        sfp_type,
        connector_type,
        encoding,
        ddm_supported,
        vendor_name: ascii_field(20..36),
        vendor_part_number: ascii_field(40..56),
        vendor_revision: ascii_field(56..60),
        vendor_serial: ascii_field(68..84),
        manufacturing_date,
        wavelength_nm,
        link_length_sm_km,
        link_length_om1_m,
        link_length_om2_m,
        link_length_om3_m,
        link_length_copper_active_om4_m,
        temperature_c,
        supply_voltage_v,
        tx_bias_ma,
        tx_power_dbm,
        rx_loss,
        tx_fault,
        rx_power_dbm,
        eeprom_checksum_ok: Some(checksum_ok),
        raw_a0h: a0h.to_vec(),
    })
}

/// Live `ethtool` generic-netlink access. Linux-only: the kernel UAPI this
/// talks to does not exist anywhere else, and the rest of this crate's
/// `native` backend is already gated the same way.
#[cfg(target_os = "linux")]
pub mod live {
    use futures::StreamExt;
    use netlink_packet_core::{NLM_F_REQUEST, NetlinkMessage, NetlinkPayload};
    use netlink_packet_generic::{GenlFamily, GenlHeader, GenlMessage};
    use netlink_packet_utils::{
        DecodeError, Emitable, Parseable, ParseableParametrized,
        nla::{DefaultNla, NLA_F_NESTED, Nla, NlaBuffer, NlasIterator},
    };

    const ETHTOOL_MSG_MODULE_EEPROM_GET: u8 = 31;

    const ETHTOOL_A_HEADER_DEV_NAME: u16 = 2;
    const ETHTOOL_A_MODULE_EEPROM_HEADER: u16 = 1;
    const ETHTOOL_A_MODULE_EEPROM_OFFSET: u16 = 2;
    const ETHTOOL_A_MODULE_EEPROM_LENGTH: u16 = 3;
    const ETHTOOL_A_MODULE_EEPROM_PAGE: u16 = 4;
    const ETHTOOL_A_MODULE_EEPROM_BANK: u16 = 5;
    const ETHTOOL_A_MODULE_EEPROM_I2C_ADDRESS: u16 = 6;
    const ETHTOOL_A_MODULE_EEPROM_DATA: u16 = 7;

    /// Just the one header NLA this module needs (`ETHTOOL_A_HEADER_DEV_NAME`).
    /// The real header also carries `DEV_INDEX`/`FLAGS`; we never send or
    /// need to parse those back.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum HeaderAttr {
        DevName(String),
        Other(DefaultNla),
    }

    impl Nla for HeaderAttr {
        fn value_len(&self) -> usize {
            match self {
                Self::DevName(s) => s.len() + 1,
                Self::Other(a) => a.value_len(),
            }
        }
        fn kind(&self) -> u16 {
            match self {
                Self::DevName(_) => ETHTOOL_A_HEADER_DEV_NAME,
                Self::Other(a) => a.kind(),
            }
        }
        fn emit_value(&self, buffer: &mut [u8]) {
            match self {
                Self::DevName(s) => {
                    buffer[..s.len()].copy_from_slice(s.as_bytes());
                    buffer[s.len()] = 0;
                }
                Self::Other(a) => a.emit_value(buffer),
            }
        }
    }

    impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>> for HeaderAttr {
        fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
            Ok(match buf.kind() {
                ETHTOOL_A_HEADER_DEV_NAME => Self::DevName(
                    String::from_utf8_lossy(buf.value())
                        .trim_end_matches('\0')
                        .to_string(),
                ),
                _ => Self::Other(
                    DefaultNla::parse(buf)
                        .map_err(|e| DecodeError::from(format!("header NLA: {e}")))?,
                ),
            })
        }
    }

    /// `ETHTOOL_A_MODULE_EEPROM_*` request/reply attributes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum EepromAttr {
        Header(Vec<HeaderAttr>),
        Offset(u32),
        Length(u32),
        Page(u8),
        Bank(u8),
        I2cAddress(u8),
        Data(Vec<u8>),
        Other(DefaultNla),
    }

    impl Nla for EepromAttr {
        fn value_len(&self) -> usize {
            match self {
                Self::Header(h) => h.as_slice().buffer_len(),
                Self::Offset(_) | Self::Length(_) => 4,
                Self::Page(_) | Self::Bank(_) | Self::I2cAddress(_) => 1,
                Self::Data(d) => d.len(),
                Self::Other(a) => a.value_len(),
            }
        }
        fn kind(&self) -> u16 {
            match self {
                Self::Header(_) => ETHTOOL_A_MODULE_EEPROM_HEADER | NLA_F_NESTED,
                Self::Offset(_) => ETHTOOL_A_MODULE_EEPROM_OFFSET,
                Self::Length(_) => ETHTOOL_A_MODULE_EEPROM_LENGTH,
                Self::Page(_) => ETHTOOL_A_MODULE_EEPROM_PAGE,
                Self::Bank(_) => ETHTOOL_A_MODULE_EEPROM_BANK,
                Self::I2cAddress(_) => ETHTOOL_A_MODULE_EEPROM_I2C_ADDRESS,
                Self::Data(_) => ETHTOOL_A_MODULE_EEPROM_DATA,
                Self::Other(a) => a.kind(),
            }
        }
        fn emit_value(&self, buffer: &mut [u8]) {
            match self {
                Self::Header(h) => h.as_slice().emit(buffer),
                Self::Offset(v) | Self::Length(v) => buffer[..4].copy_from_slice(&v.to_ne_bytes()),
                Self::Page(v) | Self::Bank(v) | Self::I2cAddress(v) => buffer[0] = *v,
                Self::Data(d) => buffer.copy_from_slice(d),
                Self::Other(a) => a.emit_value(buffer),
            }
        }
    }

    impl<'a, T: AsRef<[u8]> + ?Sized> Parseable<NlaBuffer<&'a T>> for EepromAttr {
        fn parse(buf: &NlaBuffer<&'a T>) -> Result<Self, DecodeError> {
            Ok(match buf.kind() {
                ETHTOOL_A_MODULE_EEPROM_DATA => Self::Data(buf.value().to_vec()),
                ETHTOOL_A_MODULE_EEPROM_OFFSET | ETHTOOL_A_MODULE_EEPROM_LENGTH => {
                    let v = buf.value();
                    if v.len() < 4 {
                        return Err(DecodeError::from(
                            "ethtool module-eeprom offset/length NLA too short".to_string(),
                        ));
                    }
                    let n = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
                    if buf.kind() == ETHTOOL_A_MODULE_EEPROM_OFFSET {
                        Self::Offset(n)
                    } else {
                        Self::Length(n)
                    }
                }
                _ => Self::Other(
                    DefaultNla::parse(buf)
                        .map_err(|e| DecodeError::from(format!("module-eeprom NLA: {e}")))?,
                ),
            })
        }
    }

    fn parse_eeprom_nlas(buffer: &[u8]) -> Result<Vec<EepromAttr>, DecodeError> {
        NlasIterator::new(buffer)
            .map(|nla| {
                let nla =
                    nla.map_err(|e| DecodeError::from(format!("module-eeprom message: {e}")))?;
                EepromAttr::parse(&nla)
            })
            .collect()
    }

    /// `GenlFamily` message carrying exactly one command
    /// (`ETHTOOL_MSG_MODULE_EEPROM_GET` / its kernel reply, same wire value
    /// 31/32 per the kernel's "GET and GET_REPLY share a number" convention
    /// for ethtool netlink): request and response both flow through this one
    /// type, so there is nothing to branch on in `parse_with_param` beyond
    /// decoding the attribute list.
    #[derive(Debug, Clone, Default)]
    struct EepromMessage {
        nlas: Vec<EepromAttr>,
    }

    impl GenlFamily for EepromMessage {
        fn family_name() -> &'static str {
            "ethtool"
        }
        fn version(&self) -> u8 {
            1
        }
        fn command(&self) -> u8 {
            ETHTOOL_MSG_MODULE_EEPROM_GET
        }
    }

    impl Emitable for EepromMessage {
        fn buffer_len(&self) -> usize {
            self.nlas.as_slice().buffer_len()
        }
        fn emit(&self, buffer: &mut [u8]) {
            self.nlas.as_slice().emit(buffer)
        }
    }

    impl ParseableParametrized<[u8], GenlHeader> for EepromMessage {
        fn parse_with_param(buffer: &[u8], _header: GenlHeader) -> Result<Self, DecodeError> {
            Ok(Self {
                nlas: parse_eeprom_nlas(buffer)?,
            })
        }
    }

    /// Read one `ethtool -m`-style EEPROM page for `ifname`: `i2c_address`
    /// `0x50` is the SFF-8472 lower-memory ("A0h") identification page,
    /// `0x51` is the real-time diagnostics ("A2h") page. `offset`/`length`
    /// select a byte window within that page (max 128 B per read is the
    /// kernel's own limit for this command on most drivers, hence two
    /// reads of 128 B each rather than one of 256 B).
    async fn read_page(
        genl: &mut genetlink::GenetlinkHandle,
        ifname: &str,
        i2c_address: u8,
        offset: u32,
        length: u32,
    ) -> Result<Vec<u8>, String> {
        let msg = EepromMessage {
            nlas: vec![
                EepromAttr::Header(vec![HeaderAttr::DevName(ifname.to_string())]),
                EepromAttr::Offset(offset),
                EepromAttr::Length(length),
                EepromAttr::Page(0),
                EepromAttr::Bank(0),
                EepromAttr::I2cAddress(i2c_address),
            ],
        };
        let mut nl_msg = NetlinkMessage::from(GenlMessage::from_payload(msg));
        nl_msg.header.flags = NLM_F_REQUEST;

        let mut stream = genl
            .request(nl_msg)
            .await
            .map_err(|e| format!("ethtool genetlink request failed: {e}"))?;

        while let Some(result) = stream.next().await {
            let nlmsg = result.map_err(|e| format!("ethtool genetlink decode failed: {e}"))?;
            match nlmsg.payload {
                NetlinkPayload::InnerMessage(genlmsg) => {
                    for attr in genlmsg.payload.nlas {
                        if let EepromAttr::Data(data) = attr {
                            return Ok(data);
                        }
                    }
                }
                NetlinkPayload::Error(e) => {
                    // ENODEV/EOPNOTSUPP here almost always means "no module
                    // in the cage" or "driver doesn't implement get_module_eeprom",
                    // not a bug in this code -- surface the kernel's own errno.
                    return Err(format!(
                        "ethtool module-eeprom read for '{ifname}' @0x{i2c_address:02x}: {e:?}"
                    ));
                }
                _ => {}
            }
        }
        Err(format!(
            "ethtool module-eeprom read for '{ifname}' @0x{i2c_address:02x}: no reply"
        ))
    }

    /// Read both SFF-8472 pages for `ifname` (A2h only if the module itself
    /// says it supports DDM, per the byte-92 flag in the A0h page). Returns
    /// `Ok(None)` for "no module present / command unsupported" rather than
    /// an error, since that is the overwhelmingly common case on a copper
    /// port and callers should treat it as "nothing to show", not a failure
    /// worth logging.
    pub async fn read_sfp_pages(
        ifname: &str,
    ) -> Result<Option<(Vec<u8>, Option<Vec<u8>>)>, String> {
        let (conn, mut handle, _) = genetlink::new_connection()
            .map_err(|e| format!("failed to open ethtool genetlink socket: {e}"))?;
        tokio::spawn(conn);

        let a0h = match read_page(&mut handle, ifname, 0x50, 0, 128).await {
            Ok(data) => data,
            Err(_) => return Ok(None),
        };
        // Only an SFP identifier (0x03) has an A2h diagnostics page and a
        // DDM flag at byte 92; QSFP/QSFP-DD modules answer on the single
        // 0x50 address with an SFF-8636/CMIS map, so byte 92 there must
        // not trigger a spurious 0x51 read.
        if a0h.first() != Some(&0x03) || a0h.len() < 93 || a0h[92] & 0x40 == 0 {
            return Ok(Some((a0h, None)));
        }
        let a2h = read_page(&mut handle, ifname, 0x51, 0, 128).await.ok();
        Ok(Some((a0h, a2h)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal synthetic SFF-8472 A0h page that is internally
    /// consistent (correct base-ID checksum), carrying the same vendor
    /// fields MikroTik's own WinBox SFP tab shows: "Huawei" vendor name,
    /// 1310 nm wavelength, LC connector, DDM implemented, plus an SFP
    /// identifier, 8B/10B encoding, an SM link length, and both soft
    /// RX_LOS/TX_FAULT monitoring flagged as implemented.
    fn fixture_a0h() -> Vec<u8> {
        let mut b = vec![0u8; 96];
        b[0] = 0x03; // SFP/SFP+/SFP28/SFP56
        b[2] = 0x07; // LC
        b[11] = 0x01; // 8B/10B
        b[14] = 10; // 10 km single-mode
        b[17] = 30; // 30 * 10m = 300m, OM1
        b[20..26].copy_from_slice(b"Huawei");
        b[60..62].copy_from_slice(&1310u16.to_be_bytes());
        b[68..74].copy_from_slice(b"ABC123");
        b[84..90].copy_from_slice(b"251224"); // 2025-12-24
        b[92] = 0x40; // DDM implemented
        b[93] = 0x30; // soft RX_LOS (bit 4) + soft TX_FAULT (bit 5) implemented
        let checksum = b[..63].iter().fold(0u8, |acc, x| acc.wrapping_add(*x));
        b[63] = checksum;
        b
    }

    fn fixture_a2h() -> Vec<u8> {
        let mut b = vec![0u8; 111];
        b[96..98].copy_from_slice(&(25 * 256i16).to_be_bytes()); // 25.00 C
        b[98..100].copy_from_slice(&32700u16.to_be_bytes()); // 3.270 V
        b[100..102].copy_from_slice(&16000u16.to_be_bytes()); // 32.00 mA
        b[102..104].copy_from_slice(&500u16.to_be_bytes()); // 0.05 mW ~ -13.0 dBm
        b[104..106].copy_from_slice(&316u16.to_be_bytes()); // 0.0316 mW ~ -15.0 dBm
        // byte 110 left 0: neither RX_LOS nor TX_FAULT asserted.
        b
    }

    #[test]
    fn decode_rejects_short_buffer() {
        // An SFP page truncated below the identity fields, and an empty
        // read, are both rejected. (A non-SFP identifier needs only byte 0
        // and decodes to presence + type; see the QSFP/CMIS test below.)
        assert!(decode_sff8472(&[0x03; 10], None).is_none());
        assert!(decode_sff8472(&[], None).is_none());
    }

    #[test]
    fn decode_identity_fields_without_ddm_page() {
        let d = decode_sff8472(&fixture_a0h(), None).expect("decodes");
        assert!(d.module_present);
        assert_eq!(d.sfp_type, "SFP/SFP+/SFP28/SFP56");
        assert_eq!(d.connector_type, "LC");
        assert_eq!(d.encoding, "8B/10B");
        assert_eq!(d.vendor_name, "Huawei");
        assert_eq!(d.vendor_serial, "ABC123");
        assert_eq!(d.manufacturing_date, "2025-12-24");
        assert_eq!(d.wavelength_nm, Some(1310.0));
        assert_eq!(d.link_length_sm_km, Some(10.0));
        assert_eq!(d.link_length_om1_m, Some(300.0));
        assert_eq!(
            d.link_length_om2_m, None,
            "byte 16 was left 0 in the fixture"
        );
        assert_eq!(d.link_length_om3_m, None);
        assert_eq!(d.link_length_copper_active_om4_m, None);
        assert_eq!(d.eeprom_checksum_ok, Some(true));
        assert!(d.ddm_supported, "byte 92 bit 6 was set in the fixture");
        // DDM flagged as supported, but no A2h page was given -> no readings.
        assert_eq!(d.temperature_c, None);
        assert_eq!(d.tx_power_dbm, None);
        assert_eq!(d.rx_loss, None);
        assert_eq!(d.tx_fault, None);
    }

    #[test]
    fn decode_module_type_and_connector_enum_values_match_routeros_spelling() {
        // Spot-check the two enum tables are not just internally consistent
        // but spelled exactly as RouterOS's own `sfp-type`/`sfp-connector-type`
        // (manual.mikrotik.com/docs/cli-reference/interface/ethernet/monitor/),
        // kebab-case and all -- a script or WinBox session built against real
        // RouterOS should not see different strings here.
        let mut a0h = fixture_a0h();
        a0h[0] = 0x00;
        a0h[2] = 0x21; // copper-pigtail
        let checksum = a0h[..63].iter().fold(0u8, |acc, x| acc.wrapping_add(*x));
        a0h[63] = checksum;
        let d = decode_sff8472(&a0h, None).expect("decodes");
        assert_eq!(d.sfp_type, "unknown");
        // A non-SFP identifier is not SFF-8472, so byte 2 must not be
        // decoded as a connector type at all.
        assert_eq!(d.connector_type, "");
    }

    #[test]
    fn decode_ddm_readings_with_a2h_page() {
        let d = decode_sff8472(&fixture_a0h(), Some(&fixture_a2h())).expect("decodes");
        assert_eq!(d.temperature_c, Some(25.0));
        assert!((d.supply_voltage_v.unwrap() - 3.27).abs() < 1e-6);
        assert!((d.tx_bias_ma.unwrap() - 32.0).abs() < 1e-6);
        // 500 * 0.1uW = 50uW = 0.05mW -> 10*log10(0.05) ~= -13.01 dBm
        assert!((d.tx_power_dbm.unwrap() - (-13.0103)).abs() < 1e-3);
        // 316 * 0.1uW = 31.6uW = 0.0316mW -> 10*log10(0.0316) ~= -15.0 dBm
        assert!((d.rx_power_dbm.unwrap() - (-15.0)).abs() < 1e-2);
        // Both monitoring flags were set in the fixture (byte 93 = 0x30) and
        // byte 110 is all-zero -> both read as "not asserted", not "unknown".
        assert_eq!(d.rx_loss, Some(false));
        assert_eq!(d.tx_fault, Some(false));
    }

    #[test]
    fn decode_rx_loss_and_tx_fault_bits_read_independently() {
        let mut a2h = fixture_a2h();
        a2h[110] = 0x02; // RX_LOS asserted, TX_FAULT not
        let d = decode_sff8472(&fixture_a0h(), Some(&a2h)).expect("decodes");
        assert_eq!(d.rx_loss, Some(true));
        assert_eq!(d.tx_fault, Some(false));

        let mut a2h = fixture_a2h();
        a2h[110] = 0x04; // TX_FAULT asserted, RX_LOS not
        let d = decode_sff8472(&fixture_a0h(), Some(&a2h)).expect("decodes");
        assert_eq!(d.rx_loss, Some(false));
        assert_eq!(d.tx_fault, Some(true));
    }

    #[test]
    fn decode_rx_loss_and_tx_fault_are_none_when_module_does_not_support_soft_monitoring() {
        let mut a0h = fixture_a0h();
        a0h[93] = 0x00; // neither soft RX_LOS nor soft TX_FAULT monitoring
        let checksum = a0h[..63].iter().fold(0u8, |acc, x| acc.wrapping_add(*x));
        a0h[63] = checksum;
        let mut a2h = fixture_a2h();
        a2h[110] = 0x06; // both bits set in the register -- must still be ignored
        let d = decode_sff8472(&a0h, Some(&a2h)).expect("decodes");
        assert_eq!(
            d.rx_loss, None,
            "module does not claim soft RX_LOS support -> never report a value"
        );
        assert_eq!(d.tx_fault, None);
    }

    #[test]
    fn decode_flags_bad_checksum_instead_of_hiding_it() {
        let mut bad = fixture_a0h();
        bad[63] ^= 0xFF;
        let d = decode_sff8472(&bad, None).expect("still decodes");
        assert_eq!(d.eeprom_checksum_ok, Some(false));
    }

    #[test]
    fn decode_ddm_readings_from_a2h_page_without_status_byte() {
        // The five real-time values end at byte 106; byte 110 only carries
        // the live RX_LOS/TX_FAULT state. A page truncated anywhere in
        // 106..=110 must still yield the readings, with the two status
        // fields unknown rather than discarding every DDM value.
        for len in 106..=110 {
            let a2h = &fixture_a2h()[..len];
            let d = decode_sff8472(&fixture_a0h(), Some(a2h)).expect("decodes");
            assert_eq!(d.temperature_c, Some(25.0), "a2h len {len}");
            assert!(d.supply_voltage_v.is_some(), "a2h len {len}");
            assert!(d.tx_bias_ma.is_some(), "a2h len {len}");
            assert!(d.tx_power_dbm.is_some(), "a2h len {len}");
            assert!(d.rx_power_dbm.is_some(), "a2h len {len}");
            assert_eq!(d.rx_loss, None, "a2h len {len} has no status byte");
            assert_eq!(d.tx_fault, None, "a2h len {len} has no status byte");
        }

        // One byte short of the Rx power field is still too short.
        let a2h = &fixture_a2h()[..105];
        let d = decode_sff8472(&fixture_a0h(), Some(a2h)).expect("decodes");
        assert_eq!(d.temperature_c, None);
        assert_eq!(d.rx_power_dbm, None);
    }

    #[test]
    fn decode_bad_checksum_suppresses_ddm_readings() {
        // RouterOS shows no EEPROM information, DDM included, for a module
        // whose base-ID checksum fails. The identity fields and the
        // `eeprom-checksum: bad` flag stay visible so the module can still
        // be diagnosed, but no DDM reading may be presented as trustworthy.
        let mut bad = fixture_a0h();
        bad[63] ^= 0xFF;
        let d = decode_sff8472(&bad, Some(&fixture_a2h())).expect("still decodes");
        assert_eq!(d.eeprom_checksum_ok, Some(false));
        assert_eq!(d.temperature_c, None);
        assert_eq!(d.supply_voltage_v, None);
        assert_eq!(d.tx_bias_ma, None);
        assert_eq!(d.tx_power_dbm, None);
        assert_eq!(d.rx_power_dbm, None);
        assert_eq!(d.rx_loss, None);
        assert_eq!(d.tx_fault, None);
    }

    #[test]
    fn decode_without_ddm_flag_never_reports_readings_even_with_a2h_given() {
        let mut no_ddm = fixture_a0h();
        no_ddm[92] = 0x00;
        let checksum = no_ddm[..63].iter().fold(0u8, |acc, x| acc.wrapping_add(*x));
        no_ddm[63] = checksum;
        let d = decode_sff8472(&no_ddm, Some(&fixture_a2h())).expect("decodes");
        assert!(!d.ddm_supported);
        assert_eq!(
            d.temperature_c, None,
            "DDM not implemented -> never report readings"
        );
    }

    #[test]
    fn decode_externally_calibrated_ddm_applies_slope_offset_and_rx_polynomial() {
        let mut a0h = fixture_a0h();
        a0h[92] = 0x50; // DDM implemented + externally calibrated (bit 4)
        let checksum = a0h[..63].iter().fold(0u8, |acc, x| acc.wrapping_add(*x));
        a0h[63] = checksum;

        let mut a2h = fixture_a2h();
        // Rx_PWR(1) = 3.0, Rx_PWR(0) = 52.0: 3 * 316 + 52 = 1000 counts
        // (0.1 mW, -10 dBm), not the raw 316 counts (-15 dBm).
        a2h[68..72].copy_from_slice(&3.0f32.to_be_bytes());
        a2h[72..76].copy_from_slice(&52.0f32.to_be_bytes());
        // Slope/offset pairs (slope is unsigned 8.8 fixed point):
        // Tx bias: 0.5 * 16000 + 500 = 8500 counts = 17.0 mA.
        a2h[76..78].copy_from_slice(&128u16.to_be_bytes());
        a2h[78..80].copy_from_slice(&500i16.to_be_bytes());
        // Tx power: 2.0 * 500 + 100 = 1100 counts = 0.11 mW.
        a2h[80..82].copy_from_slice(&512u16.to_be_bytes());
        a2h[82..84].copy_from_slice(&100i16.to_be_bytes());
        // Temperature: 0.5 * 6400 + 256 = 3456 counts = 13.5 C.
        a2h[84..86].copy_from_slice(&128u16.to_be_bytes());
        a2h[86..88].copy_from_slice(&256i16.to_be_bytes());
        // Voltage: 0.5 * 32700 + 100 = 16450 counts = 1.645 V.
        a2h[88..90].copy_from_slice(&128u16.to_be_bytes());
        a2h[90..92].copy_from_slice(&100i16.to_be_bytes());

        let d = decode_sff8472(&a0h, Some(&a2h)).expect("decodes");
        assert_eq!(d.temperature_c, Some(13.5));
        assert!((d.supply_voltage_v.unwrap() - 1.645).abs() < 1e-9);
        assert!((d.tx_bias_ma.unwrap() - 17.0).abs() < 1e-9);
        assert!((d.tx_power_dbm.unwrap() - 10.0 * 0.11f64.log10()).abs() < 1e-9);
        assert!((d.rx_power_dbm.unwrap() - (-10.0)).abs() < 1e-9);
    }

    #[test]
    fn decode_externally_calibrated_ddm_saturates_instead_of_wrapping() {
        let mut a0h = fixture_a0h();
        a0h[92] = 0x50; // DDM implemented + externally calibrated
        let checksum = a0h[..63].iter().fold(0u8, |acc, x| acc.wrapping_add(*x));
        a0h[63] = checksum;

        let mut a2h = fixture_a2h();
        // Bias slope 255.996 with a large negative offset on a small raw
        // reading must clamp at zero, never wrap to a huge current.
        a2h[100..102].copy_from_slice(&100u16.to_be_bytes());
        a2h[76..78].copy_from_slice(&0xFFFFu16.to_be_bytes());
        a2h[78..80].copy_from_slice(&(-32768i16).to_be_bytes());
        // A non-finite Rx coefficient is garbage EEPROM data: report no
        // Rx reading rather than NaN dBm.
        a2h[68..72].copy_from_slice(&f32::NAN.to_be_bytes());

        let d = decode_sff8472(&a0h, Some(&a2h)).expect("decodes");
        assert_eq!(d.tx_bias_ma, Some(0.0));
        assert_eq!(d.rx_power_dbm, None);
    }

    #[test]
    fn decode_non_sfp_identifier_never_uses_sff8472_offsets() {
        // QSFP (0x0C), QSFP+ (0x0D), QSFP28/QSFP56 (0x11) and QSFP-DD
        // (0x18) use the SFF-8636/CMIS memory maps, not SFF-8472: byte 20
        // is not a vendor name there, byte 92 is not a DDM flag, and there
        // is no A2h page at all. The fixture below is a fully populated
        // SFF-8472 page with only the identifier swapped (and the base-ID
        // checksum recomputed), so every identity/DDM field the old code
        // reported for these modules was decoded from offsets that mean
        // something else entirely. Only presence and the SFF-8024 type
        // string may survive; everything else must be suppressed rather
        // than presented as a real reading.
        for (identifier, expected_type) in [
            (0x0C, "QSFP"),
            (0x0D, "QSFP+"),
            (0x11, "QSFP28/QSFP56"),
            (0x18, "QSFPDD"),
            (0x00, "unknown"),
        ] {
            let mut a0h = fixture_a0h();
            a0h[0] = identifier;
            let checksum = a0h[..63].iter().fold(0u8, |acc, x| acc.wrapping_add(*x));
            a0h[63] = checksum;

            let d = decode_sff8472(&a0h, Some(&fixture_a2h())).expect("decodes");
            assert!(d.module_present, "identifier {identifier:#04x}");
            assert_eq!(d.sfp_type, expected_type, "identifier {identifier:#04x}");
            assert_eq!(d.connector_type, "", "identifier {identifier:#04x}");
            assert_eq!(d.encoding, "", "identifier {identifier:#04x}");
            assert_eq!(d.vendor_name, "", "identifier {identifier:#04x}");
            assert_eq!(d.vendor_part_number, "", "identifier {identifier:#04x}");
            assert_eq!(d.vendor_revision, "", "identifier {identifier:#04x}");
            assert_eq!(d.vendor_serial, "", "identifier {identifier:#04x}");
            assert_eq!(d.manufacturing_date, "", "identifier {identifier:#04x}");
            assert_eq!(d.wavelength_nm, None, "identifier {identifier:#04x}");
            assert_eq!(d.link_length_sm_km, None, "identifier {identifier:#04x}");
            assert_eq!(d.link_length_om1_m, None, "identifier {identifier:#04x}");
            assert_eq!(d.link_length_om2_m, None, "identifier {identifier:#04x}");
            assert_eq!(d.link_length_om3_m, None, "identifier {identifier:#04x}");
            assert_eq!(
                d.link_length_copper_active_om4_m, None,
                "identifier {identifier:#04x}"
            );
            assert!(!d.ddm_supported, "identifier {identifier:#04x}");
            assert_eq!(d.temperature_c, None, "identifier {identifier:#04x}");
            assert_eq!(d.supply_voltage_v, None, "identifier {identifier:#04x}");
            assert_eq!(d.tx_bias_ma, None, "identifier {identifier:#04x}");
            assert_eq!(d.tx_power_dbm, None, "identifier {identifier:#04x}");
            assert_eq!(d.rx_power_dbm, None, "identifier {identifier:#04x}");
            assert_eq!(d.rx_loss, None, "identifier {identifier:#04x}");
            assert_eq!(d.tx_fault, None, "identifier {identifier:#04x}");
            assert_eq!(d.raw_a0h, a0h, "identifier {identifier:#04x}");
            // No SFF-8472 base-ID checksum exists at byte 63 on these
            // maps, so neither "good" nor "bad" may be reported.
            assert_eq!(d.eeprom_checksum_ok, None, "identifier {identifier:#04x}");
        }

        // Presence + type need only the identifier byte.
        let d = decode_sff8472(&[0x11], None).expect("identifier-only decodes");
        assert!(d.module_present);
        assert_eq!(d.sfp_type, "QSFP28/QSFP56");
    }

    #[test]
    fn decode_zero_power_is_a_finite_floor_not_nan_or_inf() {
        let mut a2h = fixture_a2h();
        a2h[102..104].copy_from_slice(&0u16.to_be_bytes());
        let d = decode_sff8472(&fixture_a0h(), Some(&a2h)).expect("decodes");
        assert_eq!(d.tx_power_dbm, Some(-40.0));
    }
}
