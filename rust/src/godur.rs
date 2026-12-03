//! Go's `time.Duration` in text, as the Go package's lines and errors print it.

use std::time::Duration;

/// Go's `Duration.String`: `1s`, `1.5s`, `500ms`, `2m30s`, `10m0s`, `1h0m0s`.
pub fn string(d: Duration) -> String {
    let u = d.as_nanos().min(u128::from(u64::MAX)) as u64;
    if u == 0 {
        return "0s".to_string();
    }
    if u < 1_000_000_000 {
        let (unit, prec) = if u < 1_000 {
            ("ns", 0)
        } else if u < 1_000_000 {
            ("µs", 3)
        } else {
            ("ms", 6)
        };
        let (whole, frac) = fraction(u, prec);
        return format!("{whole}{frac}{unit}");
    }
    let (seconds, frac) = fraction(u, 9);
    let mut out = format!("{}{frac}s", seconds % 60);
    let minutes = seconds / 60;
    if minutes > 0 {
        out = format!("{}m{out}", minutes % 60);
        let hours = minutes / 60;
        if hours > 0 {
            out = format!("{hours}h{out}");
        }
    }
    out
}

/// Go's fmtFrac: `v`'s last `prec` digits as a fraction with trailing zeros dropped (no
/// point when they're all zero), and what is left of `v`.
fn fraction(v: u64, prec: u32) -> (u64, String) {
    let scale = 10u64.pow(prec);
    let (whole, mut frac) = (v / scale, v % scale);
    if frac == 0 {
        return (whole, String::new());
    }
    let mut digits = prec as usize;
    while frac % 10 == 0 {
        frac /= 10;
        digits -= 1;
    }
    (whole, format!(".{frac:0digits$}"))
}

/// The Go package's round: to the second from ten seconds, else to a tenth of one, with
/// a half rounded up as Go's `Duration.Round` does.
pub fn round(d: Duration) -> Duration {
    let unit = if d >= Duration::from_secs(10) {
        Duration::from_secs(1)
    } else {
        Duration::from_millis(100)
    };
    let (n, m) = (d.as_nanos(), unit.as_nanos());
    let r = n % m;
    let rounded = if r + r < m { n - r } else { n + m - r };
    Duration::from_nanos(rounded.min(u128::from(u64::MAX)) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_read_as_go_writes_them() {
        for (d, want) in [
            (Duration::ZERO, "0s"),
            (Duration::from_nanos(7), "7ns"),
            (Duration::from_nanos(1_500), "1.5µs"),
            (Duration::from_millis(500), "500ms"),
            (Duration::from_micros(1_250), "1.25ms"),
            (Duration::from_secs(1), "1s"),
            (Duration::from_millis(1_500), "1.5s"),
            (Duration::from_secs(60), "1m0s"),
            (Duration::from_secs(150), "2m30s"),
            (Duration::from_secs(600), "10m0s"),
            (Duration::from_secs(3600), "1h0m0s"),
            (Duration::from_millis(3_723_400), "1h2m3.4s"),
        ] {
            assert_eq!(string(d), want, "{d:?}");
        }
    }

    #[test]
    fn round_takes_tenths_then_seconds() {
        for (d, want) in [
            (Duration::from_millis(1_049), Duration::from_millis(1_000)),
            (Duration::from_millis(1_050), Duration::from_millis(1_100)),
            (Duration::from_millis(9_960), Duration::from_secs(10)),
            (Duration::from_millis(10_499), Duration::from_secs(10)),
            (Duration::from_millis(10_500), Duration::from_secs(11)),
        ] {
            assert_eq!(round(d), want, "{d:?}");
        }
    }
}
