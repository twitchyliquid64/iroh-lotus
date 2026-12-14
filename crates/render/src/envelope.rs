//! Renders envelopes as stanzas for a person to read.

use core::fmt;

use chrono::{DateTime, Local, Utc};
use wire::{
    Envelope, EnvelopeDigest, Msg, VerificationStatus,
    msg::{AmendOp, IncrementDecrement, Match},
};

use crate::{
    style::{Palette, Style},
    value,
};

/// The width of the padded field labels.
const LABEL: usize = 13;

/// One envelope, as input to a rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The digest that is shown for the envelope.
    pub digest: EnvelopeDigest,
    /// The envelope. It contains the verification status that the node
    /// that holds it calculated.
    pub envelope: Envelope,
    /// The time when the log of that node first stored the envelope, if it
    /// is known. This is local data from the clock of one machine. It is
    /// shown because an operator who reads a log needs it. Nothing acts on it.
    ///
    /// It is stored as an instant. It is shown in the time zone of the
    /// reader's machine, with the offset. Thus an operator who compares a log
    /// with their own wall clock does not have to calculate. The offset shows
    /// which clock the time was converted to.
    pub stored_at: Option<DateTime<Utc>>,
}

impl Entry {
    /// An envelope with no known arrival time.
    pub fn new(digest: EnvelopeDigest, envelope: Envelope) -> Self {
        Self {
            digest,
            envelope,
            stored_at: None,
        }
    }

    /// The same entry, with the time when its node first stored it.
    pub fn with_stored_at(mut self, stored_at: Option<DateTime<Utc>>) -> Self {
        self.stored_at = stored_at;
        self
    }
}

/// Renders envelopes, and chains of them.
///
/// All other data is optional context from the caller: the digests to mark,
/// the source of the envelopes, and whether to use colour.
#[derive(Debug, Default, Clone)]
pub struct Render {
    palette: Palette,
    root: Option<EnvelopeDigest>,
    head: Option<EnvelopeDigest>,
    header: Option<String>,
}

impl Render {
    /// A plain, unmarked rendering.
    pub fn new() -> Self {
        Self::default()
    }

    /// Renders in `palette`.
    pub fn with_palette(mut self, palette: Palette) -> Self {
        self.palette = palette;
        self
    }

    /// Marks `root`, the oldest envelope that is still kept, where it is shown.
    pub fn with_root(mut self, root: EnvelopeDigest) -> Self {
        self.root = Some(root);
        self
    }

    /// Marks `head`, the canonical head, where it is shown.
    pub fn with_head(mut self, head: EnvelopeDigest) -> Self {
        self.head = Some(head);
        self
    }

    /// Sets the source of a chain, which is shown in the line above it.
    pub fn with_header(mut self, header: impl Into<String>) -> Self {
        self.header = Some(header.into());
        self
    }

    /// Writes `envelopes`, a chain with the oldest first. It writes a line
    /// with the count, then one numbered stanza for each envelope.
    pub fn write_chain<W: fmt::Write>(&self, out: &mut W, envelopes: &[Entry]) -> fmt::Result {
        let count = plural(envelopes.len(), "envelope", "envelopes");
        let header = match &self.header {
            Some(header) => format!("{count} on {header}"),
            None => count,
        };
        writeln!(out, "{}\n", self.palette.paint(Style::Header, header))?;

        envelopes
            .iter()
            .enumerate()
            .try_for_each(|(index, entry)| self.write_stanza(out, Some(index), entry))
    }

    /// Writes the stanza of one envelope, without a number. The stanza does
    /// not show the position of the envelope, only its contents.
    pub fn write_envelope<W: fmt::Write>(&self, out: &mut W, entry: &Entry) -> fmt::Result {
        self.write_stanza(out, None, entry)
    }

    /// Returns the rendering of a chain, as [`write_chain`](Self::write_chain)
    /// writes it.
    pub fn chain(&self, envelopes: &[Entry]) -> String {
        let mut out = String::new();
        // Writing to a String cannot fail, but the `fmt::Write` type does not show this.
        let _ = self.write_chain(&mut out, envelopes);
        out
    }

    /// Returns the rendering of one envelope, as
    /// [`write_envelope`](Self::write_envelope) writes it.
    pub fn envelope(&self, entry: &Entry) -> String {
        let mut out = String::new();
        let _ = self.write_envelope(&mut out, entry);
        out
    }

    /// Writes one envelope: its digest and marks on the first line, then one
    /// field on each line, then a blank line.
    fn write_stanza<W: fmt::Write>(
        &self,
        out: &mut W,
        index: Option<usize>,
        entry: &Entry,
    ) -> fmt::Result {
        let Entry {
            digest,
            envelope,
            stored_at,
        } = entry;

        let number = index.map_or_else(String::new, |index| format!("#{index} "));
        let marks = [(self.root, "root"), (self.head, "head")]
            .into_iter()
            .filter_map(|(marked, mark)| (marked == Some(*digest)).then_some(mark))
            .collect::<Vec<_>>();
        let marks = match marks.is_empty() {
            true => String::new(),
            false => format!(
                "  {}",
                self.palette
                    .paint(Style::Mark, format!("[{}]", marks.join(", ")))
            ),
        };
        writeln!(out, "{number}{}{marks}", self.digest(digest))?;

        self.field(
            out,
            "prev",
            envelope.payload().prev_digest().map_or_else(
                || self.palette.paint(Style::Absent, "— (genesis)").to_string(),
                |prev| self.digest(prev).to_string(),
            ),
        )?;
        self.field(out, "message", self.describe(envelope.payload()))?;
        self.write_detail(out, envelope.payload())?;

        self.field(
            out,
            "verification",
            self.describe_status(envelope.verification_status()),
        )?;
        self.field_list(
            out,
            "signed by",
            envelope
                .signatures()
                .keys()
                .map(|id| id.to_hex().as_ref().to_string()),
        )?;

        // There is no data to show for each timestamp while `SignedTimestamp` is empty.
        self.field(out, "timestamps", envelope.timestamps().len())?;
        // This is last, and separate from the attested timestamps above, on
        // purpose. The local log recorded it, and it is not signed.
        self.field_list(
            out,
            "stored",
            stored_at.map(|at| {
                at.with_timezone(&Local)
                    .format("%Y-%m-%d %H:%M:%S%.3f %:z")
                    .to_string()
            }),
        )?;
        writeln!(out)
    }

    /// Writes the data of the message that is not in its one-line summary:
    /// the value that it writes, as much as fits in a stanza. If the summary
    /// line shows all of a message, this writes nothing.
    fn write_detail<W: fmt::Write>(&self, out: &mut W, msg: &Msg) -> fmt::Result {
        match msg {
            // A genesis contains the whole ledger, so its namespaces share
            // the room that one value gets in other messages.
            Msg::Init(init) => self.field_list(
                out,
                "namespaces",
                value::previews(
                    init.state
                        .namespaces
                        .iter()
                        .map(|(key, namespace)| (format!("{key} = "), &namespace.value)),
                ),
            ),
            Msg::SetNamespace(set) => {
                self.field_list(out, "value", value::preview("", &set.namespace.value))
            }
            // A cleared path has no value to show. The summary shows the clear.
            Msg::SetNamespaceKey(set) => match &set.value {
                Some(value) => self.field_list(out, "value", value::preview("", value)),
                None => Ok(()),
            },
            Msg::AmendNamespaceKey(amend) => match &amend.op {
                AmendOp::AppendEntry(entry) => {
                    self.field_list(out, "entry", value::preview("", entry))
                }
                AmendOp::IncrementDecrement(op) => self.write_clamp(out, op),
                AmendOp::DeleteMatching(predicate) => self.field_list(
                    out,
                    "matching",
                    predicate.as_ref().iter().flat_map(condition),
                ),
            },
            Msg::DeleteNamespace(_) => Ok(()),
        }
    }

    /// Writes the bounds that an increment clamps its sum to, if it has bounds.
    /// The delta alone shows the effect of the message only if there is no clamp.
    fn write_clamp<W: fmt::Write>(&self, out: &mut W, op: &IncrementDecrement) -> fmt::Result {
        let bounds = [
            op.min.map(|min| format!("at least {min}")),
            op.max.map(|max| format!("at most {max}")),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();

        match bounds.is_empty() {
            true => Ok(()),
            false => self.field(out, "clamped", bounds.join(", ")),
        }
    }

    /// Returns a digest in the colour for digests.
    fn digest(&self, digest: &EnvelopeDigest) -> impl fmt::Display {
        self.palette
            .paint(Style::Digest, digest.to_hex().as_ref().to_string())
    }

    /// Writes one labelled field.
    fn field<W: fmt::Write>(
        &self,
        out: &mut W,
        label: &str,
        value: impl fmt::Display,
    ) -> fmt::Result {
        self.field_list(out, label, [value.to_string()])
    }

    /// Writes one labelled field, with one line for each value and the label
    /// on the first line. An empty list is written as an em dash.
    ///
    /// The label is padded before it gets colour. An escape sequence is bytes
    /// that the terminal does not show, and the width counts only the bytes
    /// that the terminal shows.
    fn field_list<W: fmt::Write>(
        &self,
        out: &mut W,
        label: &str,
        values: impl IntoIterator<Item = String>,
    ) -> fmt::Result {
        let label = self.palette.paint(Style::Label, format!("{label:<LABEL$}"));

        let mut values = values.into_iter();
        let Some(first) = values.next() else {
            return writeln!(
                out,
                "   {label}  {}",
                self.palette.paint(Style::Absent, "—")
            );
        };

        writeln!(out, "   {label}  {first}")?;
        values.try_for_each(|value| writeln!(out, "   {:<LABEL$}  {value}", ""))
    }

    /// Returns a one-line summary of what a message does.
    ///
    /// The namespace and the path in it get different colours. A name in the
    /// namespace is not a name in the path. Also, a path contains key ids,
    /// which can look like digests without a colour.
    fn describe(&self, msg: &Msg) -> String {
        let namespace = |key| format!("namespace {}", self.palette.paint(Style::Namespace, key));
        let inside = |path, key| {
            format!(
                "{} in {}",
                self.palette.paint(Style::Path, path),
                namespace(key)
            )
        };
        match msg {
            Msg::Init(init) => format!(
                "init, {}",
                plural(init.state.namespaces.len(), "namespace", "namespaces")
            ),
            Msg::SetNamespace(set) => format!("set {}", namespace(&set.key)),
            Msg::SetNamespaceKey(set) => match set.value {
                Some(_) => format!("set {}", inside(&set.path, &set.key)),
                None => format!("clear {}", inside(&set.path, &set.key)),
            },
            Msg::AmendNamespaceKey(amend) => {
                let target = amend
                    .path
                    .as_ref()
                    .map_or_else(|| namespace(&amend.key), |path| inside(path, &amend.key));
                match &amend.op {
                    AmendOp::AppendEntry(_) => format!("append an entry to {target}"),
                    AmendOp::IncrementDecrement(op) => format!("add {} to {target}", op.delta),
                    AmendOp::DeleteMatching(predicate) => format!(
                        "delete entries of {target} matching {}",
                        plural(predicate.as_ref().len(), "condition", "conditions")
                    ),
                }
            }
            Msg::DeleteNamespace(delete) => format!("delete {}", namespace(&delete.key)),
        }
    }

    /// Returns the stored verification result of the envelope signatures.
    /// A node uses this status to resolve forks. This function does not
    /// calculate it again.
    fn describe_status(&self, status: &VerificationStatus) -> impl fmt::Display {
        let (style, text) = match status {
            VerificationStatus::Unchecked => (Style::Unknown, "unchecked".to_string()),
            VerificationStatus::Failed { failing_key_ids } => (
                Style::Bad,
                format!(
                    "failed, {}",
                    plural(failing_key_ids.len(), "bad signature", "bad signatures")
                ),
            ),
            VerificationStatus::AllMatched { total_weight } => {
                (Style::Good, format!("all matched, weight {total_weight}"))
            }
        };
        self.palette.paint(style, text)
    }
}

/// Returns one condition of a delete predicate: the location inside an
/// entry, and the value that must be there.
fn condition(matches: &Match) -> Vec<String> {
    let at = matches
        .path
        .as_ref()
        .map_or_else(|| "entry".to_string(), ToString::to_string);
    value::preview(&format!("{at} = "), &matches.value)
}

pub(crate) fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}
