//! Shows the value that an envelope writes.
//!
//! This is a preview, not a serialization. A value can be as small as an
//! integer or as large as a whole checkpoint. The part that fits is written
//! in a JSON shape, and the remainder is elided. A reader who needs the full
//! value must ask for JSON.
//!
//! The limits are fixed: a width for each line and a budget of lines for
//! each stanza. Thus a small write shows in full, and a checkpoint does not
//! fill the screen.

use core::fmt::Write as _;

use wire::msg::Value;

/// The number of columns a preview line can fill, after the padded label of the stanza.
const WIDTH: usize = 60;

/// The maximum number of lines in one preview, including the elision lines.
const LINES: usize = 8;

/// The number of spaces for one level of nesting.
const INDENT: usize = 2;

/// The minimum number of columns for an elided leaf, at all depths. A long
/// line gives more information than a value that is cut to nothing.
const MIN_LEAF: usize = 16;

/// Returns the preview lines of `value`, with `prefix` at the start of the
/// first line. If the whole value fits, the preview is one line. If not, the
/// value is broken over lines and elided.
pub(crate) fn preview(prefix: &str, value: &Value) -> Vec<String> {
    let mut lines = lines(value, width(prefix), 0, LINES);
    if let Some(first) = lines.first_mut() {
        *first = format!("{prefix}{first}");
    }
    lines
}

/// Returns the preview lines of a labelled list of values. The whole list
/// has one line budget, and each value gets an equal share of it.
///
/// A genesis names every namespace in the ledger. A stanza has the same room
/// for all of these namespaces together as for one large value. The share
/// prevents the first namespace from using the lines that the other
/// namespaces need.
pub(crate) fn previews<'a>(
    values: impl ExactSizeIterator<Item = (String, &'a Value)>,
) -> Vec<String> {
    let share = LINES.div_ceil(values.len().max(1));
    entries(values, 0, LINES, share, Separated::No)
}

/// Whether a list has the JSON separator between its entries.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Separated {
    Yes,
    No,
}

/// Returns the lines of `value`. The first line starts at column `start`.
/// The other lines are indented to `indent`. There are at most `budget` lines.
fn lines(value: &Value, start: usize, indent: usize, budget: usize) -> Vec<String> {
    let room = WIDTH.saturating_sub(start);

    let mut one_line = String::new();
    if write_compact(&mut one_line, value, room) {
        return vec![one_line];
    }

    match value {
        // An array of leaves is a list, not a record. Broken over lines, it
        // uses one line for each value, so it shows fewer values than one
        // elided line.
        Value::Array(items) if items.iter().all(is_leaf) => vec![elide(&one_line, room)],
        Value::Map(fields) if breakable(fields.len(), budget) => container(
            ('{', '}'),
            fields
                .iter()
                .map(|(key, value)| (format!("{}: ", quoted(key)), value)),
            indent,
            budget,
        ),
        Value::Array(items) if breakable(items.len(), budget) => container(
            ('[', ']'),
            items.iter().map(|value| (String::new(), value)),
            indent,
            budget,
        ),
        // Elide inside the quotes, not after them. A string that ends in the
        // middle of an escape looks like a broken value, not a cut value.
        Value::String(text) => vec![quoted(&elide(text, room.saturating_sub(2)))],
        // There is no room to break the remaining values. The contents of a
        // container give more information than a count of its entries, so
        // the one line contains as much of the value as fits.
        _ => vec![elide(&one_line, room)],
    }
}

/// Whether it is useful to break a container of `total` entries over
/// `budget` lines. This needs these lines:
///  - an opener and a closer,
///  - a line for an entry inside them,
///  - if there is more than one entry, a line for the count of the omitted entries.
///
/// Three lines that contain only that count give less information than one
/// elided line.
fn breakable(total: usize, budget: usize) -> bool {
    budget >= 3 + usize::from(total > 1)
}

/// Whether `value` is a leaf, where a path stops. The two container types are
/// the values that a preview can break over lines.
fn is_leaf(value: &Value) -> bool {
    !matches!(value, Value::Array(_) | Value::Map(_))
}

/// Breaks a container over its entries, one line for each entry if it fits.
/// The entries are between an opener and a closer, which use one line each.
fn container<'a>(
    (open, close): (char, char),
    values: impl ExactSizeIterator<Item = (String, &'a Value)>,
    indent: usize,
    budget: usize,
) -> Vec<String> {
    let inside = budget - 2;
    // There is no share inside a container. Its contents are one value, and
    // the part of it that needs the lines first gets them.
    let mut out = vec![open.to_string()];
    out.extend(entries(
        values,
        indent + INDENT,
        inside,
        inside,
        Separated::Yes,
    ));
    out.push(format!("{}{close}", " ".repeat(indent)));
    out
}

/// Writes each of `values` at `indent`, with its label at the start. The
/// list uses at most `budget` lines, and each value uses at most `share`
/// lines. When the budget is used, the remaining values become a count.
fn entries<'a>(
    values: impl ExactSizeIterator<Item = (String, &'a Value)>,
    indent: usize,
    budget: usize,
    share: usize,
    separated: Separated,
) -> Vec<String> {
    let pad = " ".repeat(indent);
    let total = values.len();
    let mut out: Vec<String> = Vec::new();

    for (index, (label, value)) in values.enumerate() {
        // Keep one line for the entries after this entry. They are written
        // out or elided into a count.
        let left = budget - out.len();
        let rest = total - index;
        let held = usize::from(rest > 1);
        if left <= held {
            out.push(format!("{pad}… {rest} more"));
            break;
        }

        let mut sub = lines(
            value,
            indent + width(&label),
            indent,
            (left - held).min(share.max(1)),
        )
        .into_iter();
        out.push(format!("{pad}{label}{}", sub.next().unwrap_or_default()));
        out.extend(sub);
        // Each entry except the last gets a separator. This includes the
        // entry before the `… more` line that replaces the tail, because the
        // list continues. An elided entry already shows its elision.
        let last = out.last_mut().expect("a line was just pushed");
        if separated == Separated::Yes && rest > 1 && !last.ends_with('…') {
            last.push(',');
        }
    }

    out
}

/// Writes `value` on one line. It stops when the line is longer than `room`
/// columns. A value can be a whole checkpoint, and no preview needs the full
/// string for a checkpoint.
fn write_compact(out: &mut String, value: &Value, room: usize) -> bool {
    if width(out) > room {
        return false;
    }
    match value {
        Value::String(text) => out.push_str(&quoted(text)),
        Value::Int(int) => {
            let _ = write!(out, "{int}");
        }
        Value::Bool(flag) => {
            let _ = write!(out, "{flag}");
        }
        // Use angle brackets, because JSON has no shape for a trusted key.
        // The preview does not show its metadata.
        Value::Key(key) => {
            let _ = write!(out, "<{key}>");
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                if !write_compact(out, item, room) {
                    return false;
                }
            }
            out.push(']');
        }
        Value::Map(fields) => {
            out.push('{');
            for (index, (key, field)) in fields.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "{}: ", quoted(key));
                if !write_compact(out, field, room) {
                    return false;
                }
            }
            out.push('}');
        }
    }
    width(out) <= room
}

/// Returns `text` as a JSON string literal.
fn quoted(text: &str) -> String {
    let escaped = text
        .chars()
        .map(|c| match c {
            '"' => "\\\"".to_string(),
            '\\' => "\\\\".to_string(),
            '\u{8}' => "\\b".to_string(),
            '\u{c}' => "\\f".to_string(),
            '\n' => "\\n".to_string(),
            '\r' => "\\r".to_string(),
            '\t' => "\\t".to_string(),
            c if c.is_control() => format!("\\u{:04x}", u32::from(c)),
            c => c.to_string(),
        })
        .collect::<String>();
    format!("\"{escaped}\"")
}

/// Returns `text` cut to `width` columns. A cut text ends in an ellipsis.
fn elide(text: &str, width: usize) -> String {
    let width = width.max(MIN_LEAF);
    match text.chars().count() <= width {
        true => text.to_string(),
        false => text.chars().take(width - 1).chain(['…']).collect(),
    }
}

/// Returns the number of columns of `text`. This is an approximation. The
/// text here has no colour, and a value that is wide enough to make the
/// error important is elided.
fn width(text: &str) -> usize {
    text.chars().count()
}
