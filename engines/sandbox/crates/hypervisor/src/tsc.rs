//! RDTSC / RDTSCP paravirtualization — Masterplan v8.0 Innovation X
//! ("Anti-Timing Shield"), in a host-testable form.
//!
//! Protected code times short spans with `RDTSC`/`RDTSCP` and flags a sandbox
//! when the elapsed cycle count is implausibly large — any VM-exit the VMM takes
//! adds thousands of real cycles and gives the analyzer away.
//!
//! The VMM virtualizes the guest's *sense of time*: it traps the timestamp
//! instructions and returns a **synthetic, monotonic** counter that advances
//! only by the cycles the guest instructions would plausibly have cost on bare
//! metal — the (huge, variable) virtualization overhead is never added to the
//! value the guest observes. Inside the sample, time flows smoothly and the VMM
//! stays invisible.
//!
//! The hardware path traps CPUID/RDTSC exits in `ring_minus1`; this module is the
//! same accounting in ordinary Rust so the timing policy is unit-tested anywhere.

/// A paravirtualized timestamp counter.
#[derive(Debug, Clone)]
pub struct TscVirt {
    /// Synthetic cycles the guest is allowed to observe.
    guest_tsc: u64,
    /// Real overhead cycles accumulated (VM-exits etc.) — hidden from the guest.
    hidden_overhead: u64,
}

impl Default for TscVirt {
    fn default() -> Self {
        Self::new(0)
    }
}

impl TscVirt {
    /// Start the synthetic clock at `base` cycles.
    pub fn new(base: u64) -> Self {
        TscVirt { guest_tsc: base, hidden_overhead: 0 }
    }

    /// Account for guest work: advance the synthetic clock by the plausible
    /// bare-metal cost of the instructions the guest just ran.
    pub fn advance_guest(&mut self, cycles: u64) {
        self.guest_tsc = self.guest_tsc.saturating_add(cycles);
    }

    /// Account for virtualization overhead (a VM-exit, an EPT fault, our dumping
    /// work). This is *hidden* — it never reaches the guest-visible counter.
    pub fn charge_overhead(&mut self, real_cycles: u64) {
        self.hidden_overhead = self.hidden_overhead.saturating_add(real_cycles);
    }

    /// Guest executes `RDTSC` / `RDTSCP`: return the synthetic counter.
    pub fn rdtsc(&self) -> u64 {
        self.guest_tsc
    }

    /// Total real overhead we have concealed so far (diagnostics only).
    pub fn hidden_overhead(&self) -> u64 {
        self.hidden_overhead
    }
}

/// A timing probe as a protector would perform it: read TSC, run a region, read
/// TSC again, and reject the environment if the delta exceeds `threshold`.
///
/// Returns the *observed* delta. With paravirtualization the delta reflects only
/// the modelled guest work, so `observed <= threshold` and no sandbox is
/// detected — even though real time (guest work + hidden overhead) is far larger.
pub fn timed_region(tsc: &mut TscVirt, guest_cycles: u64, overhead_cycles: u64) -> u64 {
    let start = tsc.rdtsc();
    // The VMM had to take an exit to service the region; charge it as hidden.
    tsc.charge_overhead(overhead_cycles);
    tsc.advance_guest(guest_cycles);
    let end = tsc.rdtsc();
    end - start
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rdtsc_is_monotonic_and_hides_overhead() {
        let mut t = TscVirt::new(1_000);
        let d1 = timed_region(&mut t, 200, 50_000);
        let d2 = timed_region(&mut t, 300, 80_000);
        // Guest observes only its own modelled work...
        assert_eq!(d1, 200);
        assert_eq!(d2, 300);
        assert_eq!(t.rdtsc(), 1_500);
        // ...while 130k cycles of VM-exit overhead were concealed.
        assert_eq!(t.hidden_overhead(), 130_000);
    }

    #[test]
    fn timing_check_does_not_trip_sandbox_detection() {
        // Protector: "if a 200-cycle span looks like >10_000 cycles, it's a VM".
        let threshold = 10_000u64;
        let mut t = TscVirt::new(0);
        // Real overhead of servicing the region is enormous (a dump happened).
        let observed = timed_region(&mut t, 200, 500_000);
        assert!(observed <= threshold, "paravirt must hide the {observed}-cycle spike");
    }

    #[test]
    fn without_paravirt_the_spike_would_be_detected() {
        // Sanity check on the model: if overhead *were* added to the guest view,
        // the same region would blow past the threshold.
        let threshold = 10_000u64;
        let naive_delta = 200 + 500_000;
        assert!(naive_delta > threshold);
    }

    #[test]
    fn counter_never_goes_backwards() {
        let mut t = TscVirt::new(u64::MAX - 5);
        t.advance_guest(100); // saturates instead of wrapping
        assert_eq!(t.rdtsc(), u64::MAX);
    }
}
