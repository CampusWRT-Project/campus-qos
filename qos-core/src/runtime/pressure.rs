use crate::records;
use std::fs;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Level {
    #[default]
    Normal,
    Conserve,
    Critical,
    Recovering,
}
#[derive(Default)]
pub struct Pressure {
    level: Level,
    soft: u8,
    good: u8,
    missing: bool,
}
impl Pressure {
    pub fn name(&self) -> &'static str {
        match self.level {
            Level::Normal => "normal",
            Level::Conserve => "conserve",
            Level::Critical => "critical",
            Level::Recovering => "recovering",
        }
    }
    pub fn optional(&self) -> bool {
        self.level == Level::Normal && !self.missing
    }
    pub fn detail(&self, path: &std::path::Path) -> bool {
        let dir = std::path::Path::new(records::DIR);
        self.optional()
            && records::detail_space(dir)
            && path
                .parent()
                .is_some_and(|p| p == dir || records::detail_space(p))
    }
    pub fn sample(&mut self, boot: &str) {
        self.tick(memory(boot))
    }
    fn tick(&mut self, input: Option<(u64, u64)>) {
        self.missing = input.is_none();
        let Some((available, reserve)) = input else {
            self.soft = 0;
            self.good = 0;
            if self.level != Level::Critical {
                self.level = Level::Conserve;
            }
            return;
        };
        if available >= 2 * reserve {
            self.soft = 0;
            if self.level != Level::Normal {
                self.good += 1;
                self.level = if self.good >= 10 {
                    Level::Normal
                } else {
                    Level::Recovering
                };
            }
            return;
        }
        self.good = 0;
        self.soft = if available < reserve + reserve / 2 {
            self.soft.saturating_add(1)
        } else {
            0
        };
        if available < reserve {
            self.level = Level::Critical;
        } else if self.level == Level::Recovering || (self.soft >= 3 && self.level == Level::Normal)
        {
            self.level = Level::Conserve;
        }
    }
}

fn memory(boot: &str) -> Option<(u64, u64)> {
    let raw = fs::read_to_string("/proc/meminfo").ok()?;
    let kib = |key: &str| {
        raw.lines()
            .find_map(|l| l.strip_prefix(key))?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
    };
    let (total, available) = (kib("MemTotal:")?, kib("MemAvailable:")?);
    if total == 0 || available > total {
        return None;
    }
    let path = "/tmp/campuswrt/budget.json";
    let reserve = if std::path::Path::new(path).try_exists().ok()? {
        let b = records::json_file(path, 4096)?;
        let tier = b["tier_mib"].as_u64()?;
        let r = b["reserve_kib"].as_u64()?;
        if b["boot_id"] != boot
            || b["schema_version"] != 1
            || !matches!(tier, 128 | 256 | 512)
            || r != tier * 128
        {
            return None;
        }
        if b["pressure"] == "critical" {
            return Some((0, r));
        }
        if b["pressure"] == "conserve" || b["pressure"] == "recovering" {
            return None;
        }
        r
    } else {
        // Standalone: no signed tier. Do not infer extra RAM from missing data.
        match total / 1024 {
            0..=128 => 16384,
            129..=256 => 32768,
            _ => 65536,
        }
    };
    Some((available, reserve))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn p1_pressure_hysteresis() {
        let mut p = Pressure::default();
        for _ in 0..2 {
            p.tick(Some((149, 100)));
            assert!(p.optional());
        }
        p.tick(Some((149, 100)));
        assert_eq!(p.name(), "conserve");
        p.tick(Some((99, 100)));
        assert_eq!(p.name(), "critical");
        for _ in 0..9 {
            p.tick(Some((200, 100)));
            assert_eq!(p.name(), "recovering");
        }
        p.tick(None);
        assert!(!p.optional());
        for _ in 0..9 {
            p.tick(Some((201, 100)));
            assert!(!p.optional());
        }
        p.tick(Some((200, 100)));
        assert!(p.optional());
        p.tick(Some((99, 100)));
        assert_eq!(p.name(), "critical");
        println!("B conserve tick 3, critical tick 1, recovery tick 10 after missing input");
    }
}
