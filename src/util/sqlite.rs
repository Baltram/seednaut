use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose};
use rusqlite::{Connection, MAIN_DB, types::ValueRef};
use serde_json::{Map, Value as JsonValue, json};
use std::borrow::Cow;
use std::path::Path;

use super::output;

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Quotes a SQLite identifier safely by doubling embedded double quotes.
fn quote_identifier(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

/// Reads an in-memory SQLite database and exports its tables to a JSON file.
///
/// Blob data is encoded as a Base64 string within a special JSON object: `{"__base64": "..."}`.
pub fn export_sqlite_to_json(db_bytes: &[u8], out_json_path: &Path) -> Result<()> {
    let mut conn =
        Connection::open_in_memory().context("Failed to open in-memory SQLite database")?;

    if !db_bytes.is_empty() {
        if db_bytes.len() > i32::MAX as usize {
            bail!(
                "SQLite database is too large to load into memory ({} bytes)",
                db_bytes.len()
            );
        }
        // SQLite's memdb VFS rejects WAL-mode headers (format version 2); switch
        // them to legacy journal mode (1) on the read-only in-memory buffer.
        let bytes: Cow<'_, [u8]> = if db_bytes.len() >= 100
            && &db_bytes[..16] == SQLITE_MAGIC
            && (db_bytes[18] == 2 || db_bytes[19] == 2)
        {
            let mut copy = db_bytes.to_vec();
            if copy[18] == 2 {
                copy[18] = 1;
            }
            if copy[19] == 2 {
                copy[19] = 1;
            }
            Cow::Owned(copy)
        } else {
            Cow::Borrowed(db_bytes)
        };
        conn.deserialize_read_exact(MAIN_DB, &mut &bytes[..], bytes.len(), true)
            .context("Failed to load SQLite database into memory")?;
    }

    let mut tables_stmt = conn.prepare(
        "SELECT name
         FROM sqlite_master
         WHERE type='table' AND name NOT LIKE 'sqlite_%'
         ORDER BY name;",
    )?;
    let table_names: Vec<String> = tables_stmt
        .query_map([], |row| row.get(0))?
        .collect::<Result<Vec<_>, _>>()?;

    let mut export_data = Map::new();

    for table_name in table_names {
        let sql = format!("SELECT * FROM {}", quote_identifier(&table_name));
        let mut table_stmt = conn.prepare(&sql)?;
        let column_names: Vec<String> = table_stmt
            .column_names()
            .into_iter()
            .map(String::from)
            .collect();

        let rows_iter = table_stmt.query_map([], |row| {
            let mut row_map = Map::new();
            for (i, col_name) in column_names.iter().enumerate() {
                let value = row.get_ref(i)?;
                let json_value = match value {
                    ValueRef::Null => JsonValue::Null,
                    ValueRef::Integer(i) => json!(i),
                    ValueRef::Real(f) => json!(f),
                    ValueRef::Text(t) => json!(String::from_utf8_lossy(t)),
                    ValueRef::Blob(b) => {
                        json!({
                            "__base64": general_purpose::STANDARD.encode(b)
                        })
                    }
                };
                row_map.insert(col_name.clone(), json_value);
            }
            Ok(JsonValue::Object(row_map))
        })?;

        let rows: Vec<JsonValue> = rows_iter.collect::<Result<_, _>>()?;
        export_data.insert(table_name, JsonValue::Array(rows));
    }

    let final_json = json!({ "tables": export_data });

    let json = serde_json::to_vec_pretty(&final_json).context("Failed to serialize JSON")?;
    output::write(out_json_path, &json)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose;
    use rusqlite::Connection;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn test_export_blob_to_json() -> Result<()> {
        let temp_dir = TempDir::new()?;
        let db_path = temp_dir.path().join("test.db");

        {
            let conn = Connection::open(&db_path)?;
            conn.execute("CREATE TABLE test (id INTEGER PRIMARY KEY, data BLOB)", [])?;
            let blob_data = vec![0xDE, 0xAD, 0xBE, 0xEF];
            conn.execute("INSERT INTO test (data) VALUES (?1)", [&blob_data])?;
        }

        let db_bytes = fs::read(&db_path)?;
        let json_path = temp_dir.path().join("out.json");
        export_sqlite_to_json(&db_bytes, &json_path)?;

        let json_content = fs::read_to_string(&json_path)?;
        let json: serde_json::Value = serde_json::from_str(&json_content)?;

        let table = &json["tables"]["test"];
        assert!(table.is_array());
        let row = &table[0];
        let blob_json = &row["data"];

        assert!(blob_json.is_object());
        let base64_str = blob_json["__base64"].as_str().unwrap();

        let decoded = general_purpose::STANDARD.decode(base64_str)?;
        assert_eq!(decoded, vec![0xDE, 0xAD, 0xBE, 0xEF]);

        Ok(())
    }

    #[test]
    fn test_export_table_with_quoted_name() -> Result<()> {
        let temp_dir = TempDir::new()?;
        let db_path = temp_dir.path().join("test.db");

        {
            let conn = Connection::open(&db_path)?;
            conn.execute(r#"CREATE TABLE "odd""table" (value TEXT)"#, [])?;
            conn.execute(r#"INSERT INTO "odd""table" (value) VALUES ('hello')"#, [])?;
        }

        let db_bytes = fs::read(&db_path)?;
        let json_path = temp_dir.path().join("out.json");
        export_sqlite_to_json(&db_bytes, &json_path)?;

        let json_content = fs::read_to_string(&json_path)?;
        let json: serde_json::Value = serde_json::from_str(&json_content)?;

        assert_eq!(json["tables"]["odd\"table"][0]["value"], "hello");

        Ok(())
    }

    #[test]
    fn test_export_wal_database_to_json() -> Result<()> {
        let temp_dir = TempDir::new()?;
        let db_path = temp_dir.path().join("wal.db");

        {
            let conn = Connection::open(&db_path)?;
            conn.pragma_update(None, "journal_mode", "WAL")?;
            conn.execute("CREATE TABLE kv (k TEXT, v TEXT)", [])?;
            conn.execute("INSERT INTO kv VALUES ('a', '1')", [])?;
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        }

        let db_bytes = fs::read(&db_path)?;
        assert_eq!((db_bytes[18], db_bytes[19]), (2, 2));

        let json_path = temp_dir.path().join("wal.json");
        export_sqlite_to_json(&db_bytes, &json_path)?;

        let json: serde_json::Value = serde_json::from_str(&fs::read_to_string(&json_path)?)?;
        assert_eq!(json["tables"]["kv"][0]["k"], "a");
        assert_eq!(json["tables"]["kv"][0]["v"], "1");

        Ok(())
    }

    #[test]
    fn test_export_empty_database_to_json() -> Result<()> {
        let temp_dir = TempDir::new()?;
        let json_path = temp_dir.path().join("empty.json");
        export_sqlite_to_json(&[], &json_path)?;

        let json: serde_json::Value = serde_json::from_str(&fs::read_to_string(&json_path)?)?;
        assert_eq!(json, json!({ "tables": {} }));

        Ok(())
    }
}
