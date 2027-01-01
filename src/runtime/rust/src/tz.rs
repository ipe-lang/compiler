//! Named time zones from the IANA database embedded in the runtime.
//!
//! A [`Zone`] is looked up by its exact IANA name in the database `jiff`
//! bundles into the binary, and only there. The runtime never reads `TZ`,
//! `TZDIR`, `/etc/localtime` or a zoneinfo directory, so the same program
//! with the same input gives the same date on every machine and in the
//! browser, and a zone name never becomes a file path.

use std::fmt;

use jiff::Timestamp;
use jiff::tz::{TimeZone, TimeZoneDatabase};

use crate::date::{Day, MS_PER_DAY, format_rfc3339_at_offset};
use crate::error::IpeError;

/// The longest zone name `Zone::named` reads, in bytes.
pub const MAX_ZONE_NAME_BYTES: usize = 64;

/// Why a zone name was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneRefusal {
    /// The name is empty.
    Empty,
    /// The name is longer than [`MAX_ZONE_NAME_BYTES`].
    TooLong,
    /// The name contains a NUL byte.
    ContainsNul,
    /// The embedded database has a zone whose name differs only in ASCII
    /// case; it carries that embedded spelling, never the refused text.
    CaseMismatch {
        /// The embedded zone's exact name.
        embedded: Box<str>,
    },
    /// The embedded database has no zone of that name.
    Unknown,
}

impl ZoneRefusal {
    /// The `InvalidInput` error this refusal becomes.
    pub fn into_error<E: From<IpeError>>(self) -> E {
        IpeError::invalid_input(self.to_string()).into()
    }
}

impl fmt::Display for ZoneRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("a zone name is not empty"),
            Self::TooLong => write!(
                f,
                "a zone name is at most {MAX_ZONE_NAME_BYTES} bytes long"
            ),
            Self::ContainsNul => f.write_str("a zone name contains no NUL byte"),
            Self::CaseMismatch { embedded } => write!(
                f,
                "no embedded time zone has that exact name; did you mean \"{embedded}\"?"
            ),
            Self::Unknown => f.write_str(
                "no embedded time zone has that name; zone names are IANA names such as \"America/Sao_Paulo\"",
            ),
        }
    }
}

/// A time zone from the embedded IANA database.
#[derive(Debug, Clone)]
pub struct Zone {
    /// The zone's exact embedded name.
    name: Box<str>,
    /// The zone's rules.
    tz: TimeZone,
}

impl PartialEq for Zone {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

impl Eq for Zone {}

impl Zone {
    /// The zone with exactly this IANA name in the embedded database.
    ///
    /// # Errors
    ///
    /// Refuses an empty name, a name longer than [`MAX_ZONE_NAME_BYTES`], a
    /// name with a NUL byte, a name the embedded database lacks, and a name
    /// that matches an embedded one only up to ASCII case, naming that one.
    pub fn named(name: &str) -> Result<Self, ZoneRefusal> {
        if name.is_empty() {
            return Err(ZoneRefusal::Empty);
        }
        if name.len() > MAX_ZONE_NAME_BYTES {
            return Err(ZoneRefusal::TooLong);
        }
        if name.contains('\0') {
            return Err(ZoneRefusal::ContainsNul);
        }
        // `bundled()` reads only the compiled-in data; `jiff::tz::db()` and
        // `TimeZone::system()` would consult the host and are never called.
        // Its lookup ignores ASCII case and also answers the placeholder
        // `Etc/Unknown`, which is no zone, so both are narrowed here.
        let tz = TimeZoneDatabase::bundled()
            .get(name)
            .map_err(|_| ZoneRefusal::Unknown)?;
        if tz.is_unknown() {
            return Err(ZoneRefusal::Unknown);
        }
        match tz.iana_name() {
            Some(embedded) if embedded == name => Ok(Self {
                name: name.into(),
                tz,
            }),
            Some(embedded) => Err(ZoneRefusal::CaseMismatch {
                embedded: embedded.into(),
            }),
            None => Err(ZoneRefusal::Unknown),
        }
    }

    /// Coordinated Universal Time.
    #[must_use]
    pub fn utc() -> Self {
        Self {
            name: "UTC".into(),
            tz: TimeZone::UTC,
        }
    }

    /// The zone's IANA name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The offset from UTC in force at the instant `millis`, in seconds of
    /// whole minutes, if the instant is within the zone database's range.
    ///
    /// This is the zone's one offset reading: an offset with a seconds part,
    /// which only historical local mean times have, is truncated toward zero
    /// to whole minutes, the precision RFC 3339 writes. The local day and the
    /// RFC 3339 text of one instant therefore always name the same date.
    #[must_use]
    pub fn offset_seconds_at(&self, millis: i64) -> Option<i32> {
        let instant = Timestamp::from_millisecond(millis).ok()?;
        let seconds = self.tz.to_offset(instant).seconds();
        seconds.checked_div(60)?.checked_mul(60)
    }

    /// The local day at the instant `millis` and the offset in force, as
    /// [`Zone::offset_seconds_at`] reads it, if the day is between 0001-01-01
    /// and 9999-12-31.
    #[must_use]
    pub fn local_day(&self, millis: i64) -> Option<(Day, i32)> {
        let offset = self.offset_seconds_at(millis)?;
        let local = millis.checked_add(i64::from(offset).checked_mul(1_000)?)?;
        Day::from_number(local.div_euclid(MS_PER_DAY)).map(|day| (day, offset))
    }

    /// The RFC 3339 text of the instant `millis` in this zone, with
    /// milliseconds and the numeric offset, if its local date is in range.
    #[must_use]
    pub fn format_rfc3339(&self, millis: i64) -> Option<String> {
        format_rfc3339_at_offset(millis, self.offset_seconds_at(millis)?)
    }
}

/// A zone travels as its IANA name.
#[cfg(feature = "json")]
impl serde::Serialize for Zone {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.name)
    }
}

/// Read back only through [`Zone::named`].
#[cfg(feature = "json")]
impl<'de> serde::Deserialize<'de> for Zone {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = <String as serde::Deserialize>::deserialize(deserializer)?;
        Self::named(&name).map_err(serde::de::Error::custom)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::{MAX_ZONE_NAME_BYTES, Zone, ZoneRefusal};
    use crate::date::{Day, parse_rfc3339};

    fn zone(name: &str) -> Zone {
        let found = Zone::named(name);
        assert!(found.is_ok(), "{name}: {found:?}");
        found.unwrap_or_else(|_| Zone::utc())
    }

    fn instant(text: &str) -> i64 {
        let parsed = parse_rfc3339(text);
        assert!(parsed.is_ok(), "{text}: {parsed:?}");
        parsed.unwrap_or(0)
    }

    fn day(year: i64, month: i64, mday: i64) -> Option<Day> {
        Day::from_calendar(year, month, mday).ok()
    }

    #[test]
    fn named_accepts_an_exact_embedded_name() {
        assert_eq!(zone("America/Sao_Paulo").name(), "America/Sao_Paulo");
        assert_eq!(zone("UTC"), Zone::utc());
        assert_eq!(zone("Pacific/Kiritimati").name(), "Pacific/Kiritimati");
    }

    #[test]
    fn named_refuses_an_empty_name() {
        assert!(Zone::named("UTC").is_ok());
        assert_eq!(Zone::named(""), Err(ZoneRefusal::Empty));
    }

    #[test]
    fn named_refuses_a_name_past_the_cap() {
        let at_cap = format!("America/{}", "X".repeat(MAX_ZONE_NAME_BYTES - 8));
        assert_eq!(at_cap.len(), 64);
        assert_eq!(Zone::named(&at_cap), Err(ZoneRefusal::Unknown));
        let past_cap = format!("{at_cap}X");
        assert_eq!(past_cap.len(), 65);
        assert_eq!(Zone::named(&past_cap), Err(ZoneRefusal::TooLong));
    }

    #[test]
    fn named_refuses_a_nul_byte() {
        assert!(Zone::named("Europe/London").is_ok());
        assert_eq!(
            Zone::named("Europe/London\0"),
            Err(ZoneRefusal::ContainsNul)
        );
        assert_eq!(Zone::named("\0"), Err(ZoneRefusal::ContainsNul));
    }

    #[test]
    fn named_refuses_a_path_and_unknown_names() {
        assert!(Zone::named("Etc/UTC").is_ok());
        for name in [
            "../../etc/passwd",
            "/etc/localtime",
            "/usr/share/zoneinfo/UTC",
            "localtime",
            "Etc/Unknown",
            "etc/unknown",
            "Mars/Olympus_Mons",
        ] {
            assert_eq!(Zone::named(name), Err(ZoneRefusal::Unknown), "{name}");
        }
    }

    #[test]
    fn named_refuses_a_case_only_match_and_names_the_embedded_spelling() {
        assert!(Zone::named("America/Sao_Paulo").is_ok());
        let refused = Zone::named("america/sao_paulo");
        assert_eq!(
            refused,
            Err(ZoneRefusal::CaseMismatch {
                embedded: "America/Sao_Paulo".into()
            })
        );
        let Err(refusal) = refused else { return };
        let message = refusal.to_string();
        assert!(message.contains("\"America/Sao_Paulo\""), "{message}");
        assert!(!message.contains("america/sao_paulo"), "{message}");
        assert_eq!(
            Zone::named("utc"),
            Err(ZoneRefusal::CaseMismatch {
                embedded: "UTC".into()
            })
        );
        let err: crate::error::IpeError = refusal.into_error();
        assert!(matches!(
            err,
            crate::error::IpeError::Error(crate::error::IpeErrorKind::InvalidInput, _)
        ));
    }

    #[test]
    fn sao_paulo_uses_the_database_not_a_fixed_offset() {
        let sp = zone("America/Sao_Paulo");
        assert_eq!(
            sp.local_day(instant("2026-11-28T02:30:00Z")),
            day(2026, 11, 27).map(|d| (d, -10_800))
        );
        assert_eq!(
            sp.local_day(instant("2018-11-05T12:00:00Z")),
            day(2018, 11, 5).map(|d| (d, -7_200))
        );
        assert_eq!(
            Zone::utc().local_day(instant("2026-11-28T02:30:00Z")),
            day(2026, 11, 28).map(|d| (d, 0))
        );
    }

    #[test]
    fn format_rfc3339_in_a_zone_re_parses_to_the_same_instant() {
        let sp = zone("America/Sao_Paulo");
        let millis = instant("2026-11-28T13:15:00.123Z");
        assert_eq!(
            sp.format_rfc3339(millis).as_deref(),
            Some("2026-11-28T10:15:00.123-03:00")
        );
        assert_eq!(
            Zone::utc().format_rfc3339(0).as_deref(),
            Some("1970-01-01T00:00:00.000+00:00")
        );
        for name in [
            "America/Sao_Paulo",
            "Asia/Kolkata",
            "Pacific/Kiritimati",
            "UTC",
        ] {
            let z = zone(name);
            for millis in [
                0,
                -1,
                1_541_419_200_000,
                -2_000_000_000_000,
                4_102_444_800_000,
            ] {
                let text = z.format_rfc3339(millis);
                assert!(text.is_some(), "{name} {millis}");
                let Some(text) = text else { return };
                assert_eq!(parse_rfc3339(&text), Ok(millis), "{name} {text}");
            }
        }
    }

    #[test]
    fn local_day_and_rfc3339_text_agree_under_a_seconds_offset() {
        let sp = zone("America/Sao_Paulo");
        // Local mean time, -03:06:28: 23:59:40 on 1900-01-01 at the true
        // offset is 00:00:08 on 1900-01-02 at the written -03:06.
        let millis = instant("1900-01-02T03:06:08Z");
        assert_eq!(sp.offset_seconds_at(millis), Some(-11_160));
        assert_eq!(
            sp.format_rfc3339(millis).as_deref(),
            Some("1900-01-02T00:00:08.000-03:06")
        );
        assert_eq!(sp.local_day(millis), day(1900, 1, 2).map(|d| (d, -11_160)));
        let kolkata = zone("Asia/Kolkata");
        let offset = kolkata.offset_seconds_at(instant("1850-06-01T00:00:00Z"));
        assert!(offset.is_some_and(|s| s % 60 == 0), "{offset:?}");
    }

    #[test]
    fn out_of_range_instants_are_none() {
        let sp = zone("America/Sao_Paulo");
        assert!(sp.local_day(0).is_some());
        assert_eq!(sp.local_day(i64::MAX), None);
        assert_eq!(sp.local_day(i64::MIN), None);
        assert_eq!(sp.format_rfc3339(i64::MAX), None);
    }

    /// Set only on the re-exec of this test binary that carries a hostile
    /// host zone environment.
    const HOST_ZONE_CHILD_MARKER: &str = "IPE_TZ_HOST_ZONE_CHILD";

    #[test]
    fn host_zone_environment_changes_nothing() {
        let sp = zone("America/Sao_Paulo");
        let millis = instant("2026-11-28T02:30:00Z");
        assert_eq!(
            sp.local_day(millis),
            day(2026, 11, 27).map(|d| (d, -10_800))
        );
        assert_eq!(
            sp.format_rfc3339(millis).as_deref(),
            Some("2026-11-27T23:30:00.000-03:00")
        );
        assert_eq!(
            Zone::utc().local_day(millis),
            day(2026, 11, 28).map(|d| (d, 0))
        );
        if crate::system::read_env_var(HOST_ZONE_CHILD_MARKER).is_ok() {
            return;
        }
        rerun_under_a_hostile_host_zone();
    }

    /// `TZ` and `TZDIR` are read from the real process environment, so they
    /// are set at spawn time on a re-exec of this binary that must run and
    /// pass this one test.
    fn rerun_under_a_hostile_host_zone() {
        let module = module_path!();
        let name = format!(
            "{}::host_zone_environment_changes_nothing",
            module.split_once("::").map_or(module, |(_, rest)| rest)
        );
        let rerun = e2e_support::rerun_this_test_exact(&name, |cmd| {
            cmd.arg("--test-threads=1")
                .env(HOST_ZONE_CHILD_MARKER, "1")
                .env("TZ", "Pacific/Kiritimati")
                .env("TZDIR", "/nonexistent");
        });
        assert!(
            rerun.is_ok(),
            "hostile host zone re-exec did not pass: {rerun:?}"
        );
    }

    #[test]
    fn max_offset_is_jiffs() {
        assert_eq!(
            i64::from(jiff::tz::Offset::MAX.seconds()),
            crate::instant::MAX_OFFSET_SECONDS
        );
    }

    #[cfg(feature = "json")]
    #[test]
    fn zone_serde_round_trips_through_named() {
        for name in ["America/Sao_Paulo", "UTC"] {
            let text = serde_json::to_string(&zone(name)).unwrap_or_default();
            assert_eq!(text, format!("\"{name}\""));
            assert_eq!(serde_json::from_str::<Zone>(&text).ok(), Some(zone(name)));
        }
    }

    #[cfg(feature = "json")]
    #[test]
    fn zone_deserialize_refuses_unknown_and_path_names() {
        let long = format!("\"{}\"", "a".repeat(MAX_ZONE_NAME_BYTES + 1));
        for refused in ["\"../../etc/passwd\"", "\"\"", "\"Mars/Olympus\"", &long] {
            assert!(serde_json::from_str::<Zone>(refused).is_err(), "{refused}");
        }
    }
}
