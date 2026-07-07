//! ring -2 (SMM) probes — check SMRAM lock, BootGuard, SPI protection, BIOS lock.
//!
//! These probes read MSRs and PCI config space. On Linux they need root +
//! `/dev/mem` or our ring-0 driver. On Windows they go through ring0_bridge.
//! If access is unavailable, fields are left as `None` (no panic).

use crate::FirmwareReport;

/// MSR addresses for SMM/firmware security checks.
#[cfg(target_os = "linux")]
const MSR_SMRR_PHYSBASE: u32 = 0x1F2;
const MSR_BOOTGUARD: u32 = 0x13A;

/// Check if SMRAM is locked (D_LCK bit in SMRAMC register).
#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
pub fn probe_smram(report: &mut FirmwareReport) {
    #[cfg(target_os = "linux")]
    {
        // Try reading SMRAMC via /dev/mem (PCI 0:0:0 offset 0x9D)
        // Requires root access
        match read_pci_config_byte(0, 0, 0, 0x9D) {
            Some(smramc) => {
                // Bit 4 = D_LCK (SMRAM locked)
                report.smram_locked = Some((smramc >> 4) & 1 == 1);
            }
            None => {
                // Try via our driver or MSR
                if let Some(smrr_base) = read_msr(MSR_SMRR_PHYSBASE) {
                    // If SMRR is configured, SMRAM is likely locked
                    report.smram_locked = Some(smrr_base != 0);
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        // Read through ring0_bridge driver
        // report.smram_locked = ring0_bridge::read_smram_lock();
    }
}

/// Check BootGuard status (MSR 0x13A).
pub fn probe_bootguard(report: &mut FirmwareReport) {
    #[cfg(target_arch = "x86_64")]
    {
        if let Some(bg_msr) = read_msr(MSR_BOOTGUARD) {
            // Bit 0: Boot Guard capable
            // Bit 4: Verified boot enabled
            // Bit 5: Measured boot enabled
            let capable = bg_msr & 1 != 0;
            let verified = (bg_msr >> 4) & 1 != 0;

            report.bootguard_enabled = Some(capable);
            report.bootguard_verified = Some(capable && verified);
        }
    }
}

/// Check SPI flash write protection (PR0-PR4 registers).
#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
pub fn probe_spi_protection(report: &mut FirmwareReport) {
    #[cfg(target_os = "linux")]
    {
        // SPI controller is typically at PCI 0:31:5
        // BIOS_CNTL register at offset 0xDC
        // PR0-PR4 at SPIBAR + 0x74-0x84
        match read_pci_config_byte(0, 31, 5, 0xDC) {
            Some(bios_cntl) => {
                // Bit 5 = SMM BIOS Write Protect Disable (should be 0)
                let protected = (bios_cntl >> 5) & 1 == 0;
                report.spi_write_protected = Some(protected);
            }
            None => {
                // SPI controller might be at different BDF on this platform
            }
        }
    }
}

/// Check BIOS Lock Enable (BLE) bit.
#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
pub fn probe_bios_lock(report: &mut FirmwareReport) {
    #[cfg(target_os = "linux")]
    {
        // BIOS_CNTL register: PCI 0:31:0 offset 0xDC (or 0:31:5)
        if let Some(bios_cntl) = read_pci_config_byte(0, 31, 0, 0xDC) {
            // Bit 1 = BLE (BIOS Lock Enable)
            report.bios_lock_enabled = Some((bios_cntl >> 1) & 1 == 1);
        }
    }
}

/// Read a PCI configuration space byte (Linux: /sys/bus/pci or /dev/mem).
#[cfg(target_os = "linux")]
fn read_pci_config_byte(bus: u8, dev: u8, func: u8, offset: u8) -> Option<u8> {
    use std::fs;

    let pci_path = format!(
        "/sys/bus/pci/devices/0000:{bus:02x}:{dev:02x}.{func}/config"
    );

    match fs::read(&pci_path) {
        Ok(config) => {
            if (offset as usize) < config.len() {
                Some(config[offset as usize])
            } else {
                None
            }
        }
        Err(_) => None,
    }
}

/// Read an MSR value (Linux: /dev/cpu/0/msr, requires root).
#[cfg(target_os = "linux")]
fn read_msr(msr: u32) -> Option<u64> {
    use std::fs::File;
    use std::io::{Read, Seek, SeekFrom};

    let mut f = File::open("/dev/cpu/0/msr").ok()?;
    f.seek(SeekFrom::Start(msr as u64)).ok()?;
    let mut buf = [0u8; 8];
    f.read_exact(&mut buf).ok()?;
    Some(u64::from_le_bytes(buf))
}

#[cfg(not(target_os = "linux"))]
fn read_msr(_msr: u32) -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_do_not_panic() {
        let mut report = FirmwareReport::new();
        probe_smram(&mut report);
        probe_bootguard(&mut report);
        probe_spi_protection(&mut report);
        probe_bios_lock(&mut report);
        // On dev boxes without root, all fields remain None
    }
}
