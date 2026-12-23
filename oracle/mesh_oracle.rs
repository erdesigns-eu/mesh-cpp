// SPDX-License-Identifier: Apache-2.0
//! Line-protocol oracle around the upstream Rust reference codec (mesh-wire).
//!
//! Stdin commands:
//! - `parse <input_hex>`
//! - `build <version> <type> <routing_hex> <nonce_0xhex16> <payload_hex>`
//!
//! Output lines:
//! - `ok <version> <type> <reserved_hex> <routing_hex> <nonce_0xhex16> <payload_hex>` (parse)
//! - `ok <output_hex>` (build)
//! - `err invalid_length <expected> <actual>`
//! - `err unknown_version <value>`
//! - `err unknown_cell_type <value>`
//!
//! An empty parse input arrives as a line with only the command word.
//! Protocol errors go to stderr and make the process exit with status 1.

#![deny(warnings)]

use std::io::{self, BufRead, Write};

use mesh_wire::{Cell, CellType, ParseError, PAYLOAD_SIZE};

/// Decode an even-length hex string into bytes.
fn unhex(hex: &str) -> Result<Vec<u8>, String> {
    if hex.len() % 2 != 0 {
        return Err(format!("odd hex length: {}", hex.len()));
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| "bad hex".to_string())?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| "bad hex".to_string())?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

/// Encode bytes as lowercase hex.
fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0F) as usize] as char);
    }
    out
}

/// Format a nonce as "0x" plus 16 lowercase hex digits.
fn format_nonce(nonce: u64) -> String {
    format!("0x{nonce:016x}")
}

/// Format a mesh-wire parse error as an oracle protocol error line.
fn error_line(error: ParseError) -> String {
    match error {
        ParseError::InvalidLength { expected, actual } => {
            format!("err invalid_length {expected} {actual}")
        }
        ParseError::UnknownVersion(value) => format!("err unknown_version {value}"),
        ParseError::UnknownCellType(value) => format!("err unknown_cell_type {value}"),
    }
}

/// Handle a parse command and return its output line.
fn handle_parse(fields: &[&str]) -> Result<String, String> {
    if fields.len() > 2 {
        return Err("parse takes 1 argument".to_string());
    }
    // An empty hex string arrives as a line with no second field.
    let input = if fields.len() == 2 { unhex(fields[1])? } else { Vec::new() };
    match Cell::parse(&input) {
        Ok(cell) => {
            let context = cell.routing_context();
            Ok(format!(
                "ok {} {} {} {} {} {}",
                cell.version(),
                cell.cell_type().to_u8(),
                to_hex(&cell.as_bytes()[2..4]),
                to_hex(context),
                format_nonce(cell.nonce()),
                to_hex(cell.payload())
            ))
        }
        Err(error) => Ok(error_line(error)),
    }
}

/// Handle a build command and return its output line.
fn handle_build(fields: &[&str]) -> Result<String, String> {
    if fields.len() != 6 {
        return Err("build needs 5 arguments".to_string());
    }
    let version: u8 = fields[1].parse().map_err(|_| "bad version".to_string())?;
    let raw_type: u8 = fields[2].parse().map_err(|_| "bad type".to_string())?;
    let routing = unhex(fields[3])?;
    let context: [u8; 16] = routing
        .as_slice()
        .try_into()
        .map_err(|_| "routing context must be 16 bytes".to_string())?;
    let nonce_str = fields[4];
    if nonce_str.len() != 18 || !nonce_str.starts_with("0x") {
        return Err("nonce must be 0x plus 16 hex digits".to_string());
    }
    let nonce = u64::from_str_radix(&nonce_str[2..], 16).map_err(|_| "bad nonce".to_string())?;
    let payload = unhex(fields[5])?;

    // Mirror the upstream vector test builder: type conversion, then version.
    let cell_type = match CellType::try_from(raw_type) {
        Ok(value) => value,
        Err(error) => return Ok(error_line(error)),
    };
    let mut cell = match Cell::new(version, cell_type) {
        Ok(value) => value,
        Err(error) => return Ok(error_line(error)),
    };
    cell.set_routing_context(&context);
    cell.set_nonce(nonce);
    if payload.len() != PAYLOAD_SIZE {
        return Err("payload must be 1172 bytes".to_string());
    }
    cell.payload_mut().copy_from_slice(&payload);
    Ok(format!("ok {}", to_hex(cell.as_bytes().as_slice())))
}

/// Read commands from stdin, write results to stdout.
fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line in stdin.lock().lines() {
        let line = match line {
            Ok(value) => value,
            Err(error) => {
                eprintln!("read error: {error}");
                std::process::exit(1);
            }
        };
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        let result = match fields[0] {
            "parse" => handle_parse(&fields),
            "build" => handle_build(&fields),
            other => Err(format!("unknown command: {other}")),
        };
        match result {
            Ok(response) => {
                if writeln!(out, "{response}").is_err() {
                    std::process::exit(1);
                }
            }
            Err(error) => {
                eprintln!("protocol error: {error}");
                std::process::exit(1);
            }
        }
    }
    if out.flush().is_err() {
        std::process::exit(1);
    }
}
