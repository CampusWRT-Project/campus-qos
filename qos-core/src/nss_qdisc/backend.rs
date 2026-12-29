use super::NssQdiscSnapshot;
use crate::records;
use std::{fs, io, path::Path};

const HW_SHAPER_MARKER: &str = "/tmp/campus-qos/hw_shaper_active";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HwOffloadBackend {
    #[default]
    None,
    NssEcm,
    QcaPpe,
    MtkPpe,
}

impl HwOffloadBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::NssEcm => "nss_ecm",
            Self::QcaPpe => "qca_ppe",
            Self::MtkPpe => "mtk_ppe",
        }
    }
}

pub(super) fn detect_hw_backend() -> HwOffloadBackend {
    if Path::new("/sys/module/ecm").exists() {
        return HwOffloadBackend::NssEcm;
    }
    if let Ok(entries) = fs::read_dir("/sys/kernel/debug") {
        let mut has_mtk = false;
        for entry in entries {
            let Ok(entry) = entry else {
                // An incomplete scan cannot establish which PPE family owns the port.
                return HwOffloadBackend::None;
            };
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            let p = entry.path();
            if p.join("l3_interface").exists()
                && p.join("queues").exists()
                && p.join("drop_code").exists()
            {
                return HwOffloadBackend::QcaPpe;
            }
            if name_s.starts_with("ppe") && p.join("entries").exists() {
                has_mtk = true;
            }
        }
        if has_mtk {
            return HwOffloadBackend::MtkPpe;
        }
    }
    HwOffloadBackend::None
}

pub(super) fn is_hw_flowtable_active() -> bool {
    fs::read_to_string("/tmp/campusguard/effective_offload")
        .is_ok_and(|s| s.trim() == "selective_hw")
}

/// CampusGuard uses the non-empty marker to admit upload-only coexistence.
/// Never advertise priority rules alone, an unverified tree or a failed update.
pub(super) fn publish_marker(snapshot: &NssQdiscSnapshot) -> io::Result<()> {
    if !snapshot.verified || !snapshot.qdisc_active {
        return clear_marker();
    }
    let content = format!(
        "{}:{}:{}\n",
        snapshot.backend.as_str(),
        snapshot.shaper_dev,
        snapshot.ul_kbit
    );
    let path = Path::new(HW_SHAPER_MARKER);
    if records::read(path, 128).is_ok_and(|(s, _)| s == content) {
        return Ok(());
    }
    records::write_atomic(path, &content, 128)
}

pub(super) fn marker_exists() -> bool {
    Path::new(HW_SHAPER_MARKER).exists()
}

pub(super) fn clear_marker() -> io::Result<()> {
    match fs::remove_file(HW_SHAPER_MARKER) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}
