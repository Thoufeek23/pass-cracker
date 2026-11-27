//! Printing a rainbow table as text

use std::io::{Read, Write};

use crate::error::Result;
use crate::rainbow_table::{RainbowTable, TABLE_VERSION};
use crate::reduction::{ASCII_OFFSET, CHARSET_SIZE, REDUCTION_ID};

/// Prints the header lines then one start TAB end line per chain in file order
///
/// # Errors
///
/// Anything from RainbowTable::read or PassCrackerError::Io if writing fails
pub fn dump_rainbow_table<R: Read, W: Write>(input: R, out: &mut W) -> Result<()> {
    let table = RainbowTable::read(input)?;
    let header = &table.header;
    writeln!(out, "Pass-Cracker Rainbow Table")?;
    writeln!(out, "VERSION: {TABLE_VERSION}")?;
    writeln!(out, "ALGORITHM: {}", header.algorithm.name())?;
    writeln!(out, "PASSWORD LENGTH: {}", header.password_len)?;
    writeln!(out, "CHARSET SIZE: {CHARSET_SIZE}")?;
    writeln!(out, "NUM LINKS: {}", header.num_links)?;
    writeln!(out, "ASCII OFFSET: {ASCII_OFFSET}")?;
    writeln!(out, "REDUCTION: {REDUCTION_ID}")?;

    for (start, end) in &table.chains {
        out.write_all(start)?;
        out.write_all(b"\t")?;
        out.write_all(end)?;
        out.write_all(b"\n")?;
    }
    out.flush()?;
    tracing::debug!(chains = table.chains.len(), "dumped rainbow table");
    Ok(())
}
