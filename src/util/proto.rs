use anyhow::{Context, Result};
use prost::Message;
use prost_reflect::{DescriptorPool, DynamicMessage, Kind, MessageDescriptor};
use std::sync::OnceLock;

/// Descriptor pool loaded from the generated file descriptor set
static DESCRIPTOR_POOL: OnceLock<DescriptorPool> = OnceLock::new();

/// Get or initialize the descriptor pool
fn get_descriptor_pool() -> &'static DescriptorPool {
    DESCRIPTOR_POOL.get_or_init(|| {
        let descriptor_bytes = crate::proto::DESCRIPTOR_BYTES;
        DescriptorPool::decode(descriptor_bytes).expect("Failed to decode descriptor pool")
    })
}

/// Serialize an app Snapshot protobuf message to properly formatted JSON
pub fn serialize_app_snapshot(
    snapshot: &crate::engine::types::pb::seedvault::Snapshot,
) -> Result<String> {
    to_json_pretty_hex_bytes(
        "com.stevesoltys.seedvault.proto.Snapshot",
        &snapshot.encode_to_vec(),
    )
}

/// Serialize a file BackupSnapshot protobuf message to properly formatted JSON
pub fn serialize_file_snapshot(
    snapshot: &crate::engine::types::pb::calyxos::BackupSnapshot,
) -> Result<String> {
    to_json_pretty_hex_bytes(
        "org.calyxos.backup.storage.backup.BackupSnapshot",
        &snapshot.encode_to_vec(),
    )
}

/// Serialize a protobuf message to JSON with hex-encoded `bytes` fields instead of base64.
fn to_json_pretty_hex_bytes(message_name: &str, encoded_bytes: &[u8]) -> Result<String> {
    let pool = get_descriptor_pool();

    let message_descriptor = pool.get_message_by_name(message_name).with_context(|| {
        format!(
            "Message type '{}' not found in descriptor pool",
            message_name
        )
    })?;

    let dynamic = DynamicMessage::decode(message_descriptor.clone(), encoded_bytes)
        .context("Failed to decode message bytes")?;

    let mut value: serde_json::Value =
        serde_json::to_value(&dynamic).context("Failed to serialize to JSON value")?;

    convert_bytes_fields_to_hex(&mut value, &message_descriptor);

    serde_json::to_string_pretty(&value).context("Failed to serialize to JSON")
}

/// Recursively converts `bytes` fields in a protobuf-serialized JSON object from base64 to hex.
fn convert_bytes_fields_to_hex(value: &mut serde_json::Value, desc: &MessageDescriptor) {
    let Some(map) = value.as_object_mut() else {
        return;
    };
    for (key, field_val) in map.iter_mut() {
        let Some(field) = desc.get_field_by_json_name(key) else {
            continue;
        };
        if field.is_map() {
            if let Kind::Message(entry_desc) = field.kind()
                && let Some(entries) = field_val.as_object_mut()
            {
                let value_kind = entry_desc.map_entry_value_field().kind();
                for entry_val in entries.values_mut() {
                    convert_value_for_kind(entry_val, &value_kind);
                }
            }
        } else if field.is_list() {
            if let Some(items) = field_val.as_array_mut() {
                let item_kind = field.kind();
                for item in items {
                    convert_value_for_kind(item, &item_kind);
                }
            }
        } else {
            convert_value_for_kind(field_val, &field.kind());
        }
    }
}

fn convert_value_for_kind(value: &mut serde_json::Value, kind: &Kind) {
    match kind {
        Kind::Bytes => {
            if let Some(s) = value.as_str()
                && let Ok(bytes) =
                    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, s)
            {
                *value = serde_json::Value::String(hex::encode(bytes));
            }
        }
        Kind::Message(sub_desc) => convert_bytes_fields_to_hex(value, sub_desc),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::types::pb::seedvault;
    use std::collections::HashMap;

    #[test]
    fn converts_only_bytes_fields_to_hex() {
        let b64_32 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let snap = seedvault::Snapshot {
            name: b64_32.to_string(),
            icon_chunk_ids: vec![vec![0xab; 32]],
            blobs: HashMap::from([(
                "k".to_string(),
                seedvault::snapshot::Blob {
                    id: vec![0xcd; 32],
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };

        let json: serde_json::Value =
            serde_json::from_str(&serialize_app_snapshot(&snap).unwrap()).unwrap();
        assert_eq!(json["name"], b64_32);
        assert_eq!(json["iconChunkIds"][0], hex::encode([0xab; 32]));
        assert_eq!(json["blobs"]["k"]["id"], hex::encode([0xcd; 32]));
    }
}
