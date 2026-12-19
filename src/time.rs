//! 日期時間：固定時差的曆法換算與 RFC 3339。

use std::time::{SystemTime, UNIX_EPOCH};

use crate::x509::days_from_civil;

/// 帶固定時差的時刻，精度到奈秒。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DateTime {
    /// 從 1970-01-01T00:00:00Z 起算的奈秒。
    pub unix_nanos: i128,
    pub offset_seconds: i64,
}

/// 當地日曆上的欄位。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fields {
    pub year: i64,
    pub month: i64,
    pub day: i64,
    pub hour: i64,
    pub minute: i64,
    pub second: i64,
    pub nanos: i64,
}

const SECOND: i128 = 1_000_000_000;

pub fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => 0,
    }
}

impl DateTime {
    pub fn now(offset_seconds: i64) -> DateTime {
        DateTime::from_system(SystemTime::now(), offset_seconds)
    }

    pub fn from_system(time: SystemTime, offset_seconds: i64) -> DateTime {
        let unix_nanos = match time.duration_since(UNIX_EPOCH) {
            Ok(after) => after.as_nanos() as i128,
            Err(before) => -(before.duration().as_nanos() as i128),
        };
        DateTime {
            unix_nanos,
            offset_seconds,
        }
    }

    pub fn from_unix_ms(ms: i64, offset_seconds: i64) -> DateTime {
        DateTime {
            unix_nanos: ms as i128 * 1_000_000,
            offset_seconds,
        }
    }

    /// 日期不存在或時間超出範圍就回 None。
    pub fn from_fields(fields: &Fields, offset_seconds: i64) -> Option<DateTime> {
        let f = fields;
        let date = f.day >= 1 && f.day <= days_in_month(f.year, f.month);
        let clock = (0..24).contains(&f.hour)
            && (0..60).contains(&f.minute)
            && (0..60).contains(&f.second)
            && (0..1_000_000_000).contains(&f.nanos);
        if !date || !clock || !(0..=9999).contains(&f.year) {
            return None;
        }
        let seconds = days_from_civil(f.year, f.month, f.day) * 86400
            + f.hour * 3600
            + f.minute * 60
            + f.second
            - offset_seconds;
        Some(DateTime {
            unix_nanos: seconds as i128 * SECOND + f.nanos as i128,
            offset_seconds,
        })
    }

    pub fn fields(&self) -> Fields {
        let local = self.unix_nanos + self.offset_seconds as i128 * SECOND;
        let seconds = local.div_euclid(SECOND) as i64;
        let nanos = local.rem_euclid(SECOND) as i64;
        let days = seconds.div_euclid(86400);
        let clock = seconds.rem_euclid(86400);
        // 以三月為年初的 400 年週期換算。
        let z = days + 719468;
        let era = z.div_euclid(146097);
        let doe = z.rem_euclid(146097);
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
        Fields {
            year,
            month,
            day: doy - (153 * mp + 2) / 5 + 1,
            hour: clock / 3600,
            minute: clock / 60 % 60,
            second: clock % 60,
            nanos,
        }
    }

    pub fn unix_ms(&self) -> i64 {
        self.unix_nanos.div_euclid(1_000_000) as i64
    }

    pub fn plus_ms(&self, ms: i64) -> DateTime {
        DateTime {
            unix_nanos: self.unix_nanos + ms as i128 * 1_000_000,
            offset_seconds: self.offset_seconds,
        }
    }

    fn with_fraction(&self, fraction: &str) -> String {
        let f = self.fields();
        let sign = if self.offset_seconds < 0 { '-' } else { '+' };
        let offset = self.offset_seconds.abs();
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{fraction}{sign}{:02}:{:02}",
            f.year,
            f.month,
            f.day,
            f.hour,
            f.minute,
            f.second,
            offset / 3600,
            offset / 60 % 60,
        )
    }

    /// 小數位數依內容取 0、3、6 或 9 位。
    pub fn rfc3339(&self) -> String {
        let nanos = self.fields().nanos;
        let fraction = if nanos == 0 {
            String::new()
        } else if nanos % 1_000_000 == 0 {
            format!(".{:03}", nanos / 1_000_000)
        } else if nanos % 1000 == 0 {
            format!(".{:06}", nanos / 1000)
        } else {
            format!(".{nanos:09}")
        };
        self.with_fraction(&fraction)
    }

    pub fn rfc3339_ms(&self) -> String {
        let nanos = self.fields().nanos;
        self.with_fraction(&format!(".{:03}", nanos / 1_000_000))
    }

    /// 固定 9 位小數；時差為 0 時寫成 `Z`。
    pub fn rfc3339_nanos(&self) -> String {
        let text = self.with_fraction(&format!(".{:09}", self.fields().nanos));
        match text.strip_suffix("+00:00") {
            Some(start) => format!("{start}Z"),
            None => text,
        }
    }

    pub fn parse_rfc3339(text: &str) -> Option<DateTime> {
        let bytes = text.as_bytes();
        if !text.is_ascii() || bytes.len() < 20 {
            return None;
        }
        let digits = |from: usize, count: usize| -> Option<i64> {
            let part = text.get(from..from + count)?;
            if part.bytes().all(|b| b.is_ascii_digit()) {
                part.parse().ok()
            } else {
                None
            }
        };
        let separators = bytes[4] == b'-'
            && bytes[7] == b'-'
            && matches!(bytes[10], b'T' | b't' | b' ')
            && bytes[13] == b':'
            && bytes[16] == b':';
        if !separators {
            return None;
        }
        let mut at = 19usize;
        let mut nanos = 0i64;
        if bytes[at] == b'.' {
            at += 1;
            let start = at;
            let mut scale = 100_000_000i64;
            while at < bytes.len() && bytes[at].is_ascii_digit() {
                nanos += (bytes[at] - b'0') as i64 * scale;
                scale /= 10;
                at += 1;
            }
            if at == start {
                return None;
            }
        }
        let rest = &text[at..];
        let offset = if rest == "Z" || rest == "z" {
            0
        } else {
            let zone = rest.as_bytes();
            if zone.len() != 6 || zone[3] != b':' || !matches!(zone[0], b'+' | b'-') {
                return None;
            }
            let hours = digits(at + 1, 2)?;
            let minutes = digits(at + 4, 2)?;
            if hours > 23 || minutes > 59 {
                return None;
            }
            let size = hours * 3600 + minutes * 60;
            if zone[0] == b'-' { -size } else { size }
        };
        let fields = Fields {
            year: digits(0, 4)?,
            month: digits(5, 2)?,
            day: digits(8, 2)?,
            hour: digits(11, 2)?,
            minute: digits(14, 2)?,
            second: digits(17, 2)?,
            nanos,
        };
        DateTime::from_fields(&fields, offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prints_and_parses() {
        for text in [
            "2026-08-12T12:00:00+08:00",
            "2026-12-31T23:59:59.999+08:00",
            "2024-02-29T00:00:00.000001+00:00",
            "1969-12-31T23:59:59.999999999+00:00",
            "2000-01-01T00:00:00-09:30",
        ] {
            assert_eq!(DateTime::parse_rfc3339(text).unwrap().rfc3339(), text);
        }
        let time = DateTime::from_unix_ms(1_786_507_200_123, 28800);
        assert_eq!(time.rfc3339_ms(), "2026-08-12T12:00:00.123+08:00");
        assert_eq!(time.unix_ms(), 1_786_507_200_123);
        assert_eq!(
            time.plus_ms(-124).rfc3339_ms(),
            "2026-08-12T11:59:59.999+08:00"
        );
        for text in [
            "",
            "2026-02-29T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:00:00",
            "2026-01-01T00:00:00.Z",
            "2026-01-01T00:00:00+8:00",
            "２026-01-01T00:00:00Z",
        ] {
            assert_eq!(DateTime::parse_rfc3339(text), None, "{text}");
        }
    }

    #[test]
    fn every_day_for_four_centuries_round_trips() {
        for day in -60_000i64..90_000 {
            let time = DateTime::from_unix_ms(day * 86_400_000, 0);
            assert_eq!(DateTime::from_fields(&time.fields(), 0), Some(time));
        }
    }
}
