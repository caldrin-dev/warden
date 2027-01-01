//! Read only the capacity and scheduling fields of the requested worker.
//! Parse the bounded upstream bytes directly, so duplicate fields fail closed.
use serde::{Deserialize, Deserializer, de::Error as _};
use serde_json::{Value, json, value::RawValue};

// Serde also accepts positional arrays for structs. Without field names an
// upstream schema change can turn an unrelated count into a capacity.
fn object<'de, T: Deserialize<'de>, D: Deserializer<'de>>(data: D) -> Result<T, D::Error> {
    let raw = <&RawValue>::deserialize(data)?.get();
    if !raw.starts_with('{') {
        return Err(D::Error::custom("expected an object"));
    }
    serde_json::from_str(raw).map_err(D::Error::custom)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct WorkerStatus<'a> {
    #[serde(rename = "ID")]
    id: &'a str,
    status: &'a str,
    drain: bool,
    scheduling_eligibility: &'a str,
    #[serde(deserialize_with = "object")]
    node_resources: Resources,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Resources {
    #[serde(deserialize_with = "object")]
    cpu: Cpu,
    #[serde(deserialize_with = "object")]
    memory: Memory,
}

#[derive(Deserialize)]
struct Cpu {
    #[serde(rename = "CpuShares")]
    shares: u64,
}

#[derive(Deserialize)]
struct Memory {
    #[serde(rename = "MemoryMB")]
    megabytes: u64,
}

pub(super) fn status(bytes: &[u8], expected: &[u8; 36]) -> Option<Value> {
    let mut input = serde_json::Deserializer::from_slice(bytes);
    let node: WorkerStatus<'_> = object(&mut input).ok()?;
    input.end().ok()?;
    if node.id.as_bytes() != expected
        || !matches!(
            node.status,
            "initializing" | "ready" | "down" | "disconnected"
        )
        || !matches!(node.scheduling_eligibility, "eligible" | "ineligible")
    {
        return None;
    }
    Some(json!({
        "ID": node.id,
        "Status": node.status,
        "Drain": node.drain,
        "SchedulingEligibility": node.scheduling_eligibility,
        "NodeResources": {
            "Cpu": {"CpuShares": node.node_resources.cpu.shares},
            "Memory": {"MemoryMB": node.node_resources.memory.megabytes}
        }
    }))
}
