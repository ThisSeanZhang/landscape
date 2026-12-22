mod cpu;
mod status;
mod temperature;

// TODO: Collect SMART / NVMe disk health separately at a slower cadence.
// Skip sleeping drives and report unavailable health data as unknown.

pub use status::SystemStatusService;
