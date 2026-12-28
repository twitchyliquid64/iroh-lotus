//! The catalog, inventory, receipts and metadata index share one SQLite
//! transaction. Imported datasets are keyed by the publishing endpoint.
//!
//! A record of this library has at least one file. A removal is a soft delete:
//! the record or file moves to `deleted`, where nothing shows or serves it, and
//! a writer can restore it. After [`KEEP_DELETED`] it is gone, and maintenance
//! erases each file that no record and no soft-deleted record uses.
//!
//! `fetches` logs each file that this library sends. A row keeps the title and
//! the name of the reader at that time, because both can change or go away.

use std::{
    collections::BTreeSet,
    path::Path,
    sync::{Mutex, MutexGuard},
    time::Duration,
};

use library_client::{
    Deleted, Deposit, Digest, Document, Metadata, Publication, Receipt, Search, Upload,
};
use rusqlite::{Connection, OptionalExtension, params};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("record or document was not found")]
    NotFound,
    #[error("only the publishing library can edit this record")]
    Foreign,
    #[error("record version or request ID conflicts with the current state")]
    Conflict,
    #[error("this file already belongs to record {0}")]
    Duplicate(String),
    #[error("{0}")]
    Invalid(&'static str),
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

type Result<T> = std::result::Result<T, Error>;

/// The layout of the search index. A change makes the next start rebuild it.
const INDEX_VERSION: u32 = 1;

/// How long a soft-deleted record can be restored.
const KEEP_DELETED: Duration = Duration::from_hours(30 * 24);

const DELETED_PAGE: u32 = 100;

/// How long a request for a later part of a file belongs to the fetch before it.
const FETCH_WINDOW: Duration = Duration::from_hours(1);

/// Reader is who receives a file from this library.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reader {
    /// Another library, by its endpoint ID and its name in the ledger.
    Library { id: String, name: String },
    /// A client of the HTTP listener, which has no identity.
    Http,
}

/// Fetch is one row of the fetch log.
#[derive(Clone, Debug)]
pub struct Fetch {
    pub at: String,
    pub reader: Reader,
    pub title: String,
    /// The record that has the file now.
    pub record: Option<String>,
    pub size: u64,
    pub sent: u64,
}

/// The order of search results.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sort {
    /// Best match first, or by title when the query has no text.
    #[default]
    Relevance,
    Title,
    Newest,
    /// Latest arrival at this library first, by the clock of this library.
    Added,
}

/// Term is a metadata field whose values readers share.
#[derive(Clone, Copy, Debug)]
pub enum Term {
    Kind,
    Tag,
    Author,
    Publisher,
}

impl Term {
    fn path(self) -> &'static str {
        match self {
            Self::Kind => "$.metadata.kind",
            Self::Tag => "$.metadata.tags",
            Self::Author => "$.metadata.authors",
            Self::Publisher => "$.metadata.publisher",
        }
    }
}

pub struct Catalog {
    db: Mutex<Connection>,
    origin: String,
}

impl Catalog {
    pub fn open(path: &Path, origin: String) -> Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            -- A container can have no writable directory for temporary files.
            PRAGMA temp_store = MEMORY;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS records (
                rowid INTEGER PRIMARY KEY, origin TEXT NOT NULL, id TEXT NOT NULL,
                kind TEXT NOT NULL, body TEXT NOT NULL, UNIQUE (origin, id)
            );
            CREATE TABLE IF NOT EXISTS documents (
                record INTEGER NOT NULL REFERENCES records(rowid) ON DELETE CASCADE,
                digest TEXT NOT NULL, format TEXT NOT NULL, PRIMARY KEY(record, digest)
            );
            CREATE INDEX IF NOT EXISTS documents_digest ON documents(digest);
            CREATE TABLE IF NOT EXISTS added (
                origin TEXT NOT NULL, id TEXT NOT NULL, at INTEGER NOT NULL,
                PRIMARY KEY(origin, id)
            );
            CREATE TABLE IF NOT EXISTS inventory (
                origin TEXT NOT NULL, digest TEXT NOT NULL, PRIMARY KEY(origin, digest)
            );
            CREATE INDEX IF NOT EXISTS inventory_digest ON inventory(digest);
            CREATE TABLE IF NOT EXISTS receipts (
                writer TEXT NOT NULL, request TEXT NOT NULL, fingerprint TEXT NOT NULL,
                body TEXT NOT NULL, PRIMARY KEY(writer, request)
            );
            CREATE TABLE IF NOT EXISTS snapshots (
                origin TEXT NOT NULL, kind TEXT NOT NULL, digest TEXT NOT NULL,
                PRIMARY KEY(origin, kind)
            );
            CREATE TABLE IF NOT EXISTS deleted (
                deletion INTEGER PRIMARY KEY AUTOINCREMENT,
                body TEXT NOT NULL, at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS fetches (
                fetch INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,
                library TEXT, name TEXT, digest TEXT NOT NULL, title TEXT NOT NULL,
                size INTEGER NOT NULL, sent INTEGER NOT NULL DEFAULT 0
            );
        ",
        )?;
        let version: u32 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
        let catalog = Self {
            db: Mutex::new(db),
            origin,
        };
        if version < INDEX_VERSION {
            catalog.rebuild_index()?;
        }
        Ok(catalog)
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().expect("catalog lock must not poison")
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn owned_id<'a>(&self, id: &'a str) -> Result<&'a str> {
        let (origin, id) = split_id(id)?;
        if origin != self.origin {
            return Err(Error::Foreign);
        }
        Ok(id)
    }

    pub fn show(&self, id: &str) -> Result<(String, Publication)> {
        let (origin, id) = split_id(id)?;
        Ok((origin.to_owned(), read_record(&self.db(), origin, id)?))
    }

    pub fn records(&self, origin: &str) -> Result<Vec<Publication>> {
        let db = self.db();
        let mut statement = db.prepare("SELECT body FROM records WHERE origin = ?1 ORDER BY id")?;
        statement
            .query_map([origin], |row| row.get::<_, String>(0))?
            .map(|body| Ok(serde_json::from_str(&body?)?))
            .collect()
    }

    /// Search returns one row more than the page limit when a next page exists.
    pub fn search(
        &self,
        query: &Search,
        active: &BTreeSet<String>,
        sort: Sort,
    ) -> Result<Vec<(String, Publication)>> {
        let title = "json_extract(r.body, '$.metadata.title') COLLATE NOCASE, r.origin, r.id";
        let order = match sort {
            Sort::Relevance if text_filter(query)?.is_some() => format!(
                "(SELECT bm25(search, 10.0, 1.0, 5.0) FROM search
                    WHERE search MATCH ?3 AND rowid = r.rowid), {title}"
            ),
            Sort::Relevance | Sort::Title => title.to_owned(),
            Sort::Newest => format!("json_extract(r.body, '$.metadata.published') DESC, {title}"),
            Sort::Added => format!(
                "(SELECT at FROM added a WHERE a.origin = r.origin AND a.id = r.id) DESC, {title}"
            ),
        };
        self.matching(
            query,
            active,
            "r.origin, r.body",
            &format!("ORDER BY {order}"),
            i64::from(page_limit(query)) + 1,
            |row| Ok((row.get(0)?, row.get::<_, String>(1)?)),
        )?
        .into_iter()
        .map(|(origin, body)| Ok((origin, serde_json::from_str(&body)?)))
        .collect()
    }

    /// Total counts the records that match, on all pages.
    pub fn total(&self, query: &Search, active: &BTreeSet<String>) -> Result<u32> {
        let query = first_page(query);
        let rows: Vec<u32> = self.matching(&query, active, "count(*)", "", 1, |row| row.get(0))?;
        Ok(rows.into_iter().sum())
    }

    /// Kinds counts the matches of each kind, largest first. It ignores the kind filter.
    pub fn kinds(&self, query: &Search, active: &BTreeSet<String>) -> Result<Vec<(String, u32)>> {
        let query = Search {
            kind: None,
            ..first_page(query)
        };
        self.groups(&query, active, "lower(r.kind)")
    }

    /// Origins counts the matches of each library, largest first. It ignores the library filter.
    pub fn origins(&self, query: &Search, active: &BTreeSet<String>) -> Result<Vec<(String, u32)>> {
        let query = Search {
            library: None,
            ..first_page(query)
        };
        self.groups(&query, active, "r.origin")
    }

    /// Terms counts the records that use each value of a field, most used first.
    /// Values that differ only in case are separate, so a reader can find variants.
    pub fn terms(&self, term: Term, active: &BTreeSet<String>) -> Result<Vec<(String, u32)>> {
        let active = serde_json::to_string(active)?;
        let db = self.db();
        let mut statement = db.prepare(
            "SELECT t.value, count(DISTINCT r.rowid) FROM records r, json_each(r.body, ?3) t
             WHERE (r.origin = ?1 OR r.origin IN (SELECT value FROM json_each(?2)))
                AND t.value <> ''
             GROUP BY 1 ORDER BY 2 DESC, 1",
        )?;
        Ok(statement
            .query_map(params![self.origin, active, term.path()], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?
            .collect::<rusqlite::Result<_>>()?)
    }

    fn groups(
        &self,
        query: &Search,
        active: &BTreeSet<String>,
        key: &str,
    ) -> Result<Vec<(String, u32)>> {
        self.matching(
            query,
            active,
            &format!("{key}, count(*)"),
            "GROUP BY 1 ORDER BY 2 DESC, 1",
            -1,
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
    }

    fn matching<T>(
        &self,
        query: &Search,
        active: &BTreeSet<String>,
        columns: &str,
        tail: &str,
        limit: i64,
        read: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>> {
        let filter = text_filter(query)?;
        let active = serde_json::to_string(active)?;
        let db = self.db();
        let mut statement = db.prepare(&format!(
            "
            SELECT {columns}
            FROM records r
            WHERE (r.origin = ?1 OR r.origin IN (SELECT value FROM json_each(?2)))
                AND (?3 IS NULL OR r.rowid IN (SELECT rowid FROM search WHERE search MATCH ?3))
                AND (?4 IS NULL OR r.kind = ?4 COLLATE NOCASE)
                AND (?5 IS NULL OR r.origin = ?5)
                AND (?6 IS NULL AND ?7 IS NULL OR EXISTS (
                    SELECT 1 FROM documents d WHERE d.record = r.rowid
                        AND (?6 IS NULL OR d.digest = ?6) AND (?7 IS NULL OR d.format = ?7)
                ))
                AND (?8 IS NULL OR ?8 = EXISTS (
                    SELECT 1 FROM documents d JOIN inventory i USING (digest)
                    WHERE d.record = r.rowid AND i.origin = ?1
                ))
            {tail} LIMIT ?9 OFFSET ?10
        "
        ))?;
        Ok(statement
            .query_map(
                params![
                    self.origin,
                    active,
                    filter,
                    query.kind,
                    query.library,
                    query.digest.map(|hash| hash.to_string()),
                    query.format.map(|format| format.media_type()),
                    query.local,
                    limit,
                    query.offset,
                ],
                read,
            )?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn document(
        &self,
        hash: Digest,
        active: &BTreeSet<String>,
    ) -> Result<Option<(String, Document)>> {
        let db = self.db();
        let active = serde_json::to_string(active)?;
        let row: Option<(String, String)> = db
            .query_row(
                "
            SELECT r.origin || '/' || r.id, r.body
            FROM documents d JOIN records r ON r.rowid = d.record
            WHERE d.digest = ?1 AND (r.origin = ?2 OR r.origin IN (SELECT value FROM json_each(?3)))
            ORDER BY r.origin = ?2 DESC, r.origin, r.id LIMIT 1
        ",
                params![hash.to_string(), self.origin, active],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        row.map(|(id, body)| {
            let record: Publication = serde_json::from_str(&body)?;
            record
                .documents
                .into_iter()
                .find(|doc| doc.hash == hash)
                .map(|doc| (id, doc))
                .ok_or(Error::NotFound)
        })
        .transpose()
    }

    pub fn linked(&self, id: &str, active: &BTreeSet<String>) -> Result<BTreeSet<String>> {
        let (_, record) = self.show(id)?;
        let mut links: BTreeSet<_> = record.metadata.same_edition_as.into_iter().collect();
        let active = serde_json::to_string(active)?;
        let db = self.db();
        let mut statement = db.prepare(
            "
            SELECT origin || '/' || id FROM records
            WHERE (origin = ?1 OR origin IN (SELECT value FROM json_each(?2)))
                AND ?3 IN (SELECT value FROM json_each(body, '$.metadata.same_edition_as'))
        ",
        )?;
        links.extend(
            statement
                .query_map(params![self.origin, active, id], |row| {
                    row.get::<_, String>(0)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?,
        );
        links.remove(id);
        Ok(links)
    }

    pub fn inventory(&self, origin: &str) -> Result<BTreeSet<Digest>> {
        let db = self.db();
        let mut statement = db.prepare("SELECT digest FROM inventory WHERE origin = ?1")?;
        statement
            .query_map([origin], |row| row.get::<_, String>(0))?
            .map(|row| {
                row?.parse()
                    .map_err(|_| Error::Invalid("invalid stored digest"))
            })
            .collect()
    }

    pub fn sources(&self, hash: Digest) -> Result<Vec<String>> {
        let db = self.db();
        let mut statement =
            db.prepare("SELECT origin FROM inventory WHERE digest = ?1 ORDER BY origin")?;
        Ok(statement
            .query_map([hash.to_string()], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn has(&self, hash: Digest) -> Result<bool> {
        Ok(self.db().query_row(
            "SELECT EXISTS (SELECT 1 FROM inventory WHERE origin = ?1 AND digest = ?2)",
            params![self.origin, hash.to_string()],
            |row| row.get(0),
        )?)
    }

    pub fn retain(&self, hash: Digest) -> Result<()> {
        add_inventory(&self.db(), &self.origin, hash)
    }

    pub fn remove(&self, hash: Digest) -> Result<()> {
        self.db().execute(
            "DELETE FROM inventory WHERE origin = ?1 AND digest = ?2",
            params![self.origin, hash.to_string()],
        )?;
        Ok(())
    }

    pub fn receipt(
        &self,
        writer: &str,
        upload: &Upload,
        doc: &Document,
    ) -> Result<Option<Receipt>> {
        let fingerprint = fingerprint(upload, doc)?;
        receipt(&self.db(), writer, &upload.request_id, &fingerprint)
    }

    pub fn deposit(
        &self,
        writer: &str,
        upload: Upload,
        doc: Document,
        copy: Option<String>,
    ) -> Result<Receipt> {
        let fingerprint = fingerprint(&upload, &doc)?;
        let mut db = self.db();
        let tx = db.transaction()?;
        if let Some(receipt) = receipt(&tx, writer, &upload.request_id, &fingerprint)? {
            return Ok(receipt);
        }

        let (id, version) = match upload.action {
            Deposit::Copy { digest } if digest == doc.hash => (copy.ok_or(Error::NotFound)?, 0),
            Deposit::Copy { .. } => {
                return Err(Error::Invalid(
                    "the file does not match the requested digest",
                ));
            }
            Deposit::Create { metadata } => {
                if let Some(id) = owner(&tx, &self.origin, doc.hash)? {
                    return Err(Error::Duplicate(format!("{}/{id}", self.origin)));
                }
                let record = Publication {
                    id: rand::random::<u128>().to_string(),
                    version: 1,
                    metadata: *metadata,
                    documents: vec![doc.clone()],
                };
                put(&tx, &self.origin, &record)?;
                (format!("{}/{}", self.origin, record.id), record.version)
            }
            Deposit::Attach { id, version } => {
                let bare = self.owned_id(&id)?;
                let mut record = read_record(&tx, &self.origin, bare)?;
                check_version(&record, version)?;
                if !record.documents.iter().any(|other| other.hash == doc.hash) {
                    if let Some(id) = owner(&tx, &self.origin, doc.hash)? {
                        return Err(Error::Duplicate(format!("{}/{id}", self.origin)));
                    }
                    record.documents.push(doc.clone());
                    record.version += 1;
                    put(&tx, &self.origin, &record)?;
                }
                (id, record.version)
            }
        };
        add_inventory(&tx, &self.origin, doc.hash)?;
        let receipt = Receipt {
            id,
            digest: doc.hash,
            version,
        };
        tx.execute(
            "INSERT INTO receipts VALUES (?1, ?2, ?3, ?4)",
            params![
                writer,
                upload.request_id,
                fingerprint,
                serde_json::to_string(&receipt)?,
            ],
        )?;
        tx.commit()?;
        Ok(receipt)
    }

    pub fn edit(
        &self,
        id: &str,
        version: u64,
        change: impl FnOnce(&mut Publication) -> Result<()>,
    ) -> Result<Publication> {
        let id = self.owned_id(id)?;
        let mut db = self.db();
        let tx = db.transaction()?;
        let mut record = read_record(&tx, &self.origin, id)?;
        check_version(&record, version)?;
        change(&mut record)?;
        record.version += 1;
        put(&tx, &self.origin, &record)?;
        tx.commit()?;
        Ok(record)
    }

    /// Detach soft-deletes one file of a record. The last file stays.
    pub fn detach(&self, id: &str, hash: Digest, version: u64) -> Result<Publication> {
        let id = self.owned_id(id)?;
        let mut db = self.db();
        let tx = db.transaction()?;
        let mut record = read_record(&tx, &self.origin, id)?;
        check_version(&record, version)?;
        let index = record
            .documents
            .iter()
            .position(|doc| doc.hash == hash)
            .ok_or(Error::NotFound)?;
        if record.documents.len() == 1 {
            return Err(Error::Invalid(
                "this is the only file of the record; delete the record instead",
            ));
        }
        let removed = Publication {
            documents: vec![record.documents.remove(index)],
            ..record.clone()
        };
        record.version += 1;
        put(&tx, &self.origin, &record)?;
        self.set_aside(&tx, &removed)?;
        tx.commit()?;
        Ok(record)
    }

    /// Delete soft-deletes a record and its files.
    pub fn delete(&self, id: &str, version: u64) -> Result<Deleted> {
        let id = self.owned_id(id)?;
        let mut db = self.db();
        let tx = db.transaction()?;
        let record = read_record(&tx, &self.origin, id)?;
        check_version(&record, version)?;
        drop_record(&tx, &self.origin, id)?;
        let deletion = self.set_aside(&tx, &record)?;
        let deleted = self.read_deleted(&tx, "WHERE deletion = ?1", [deletion])?;
        tx.commit()?;
        deleted.into_iter().next().ok_or(Error::NotFound)
    }

    /// Merge moves the files of a record to another record and soft-deletes the
    /// first. Links to it from the records of this library follow.
    pub fn merge(
        &self,
        id: &str,
        version: u64,
        into: &str,
        into_version: u64,
    ) -> Result<Publication> {
        let from = self.owned_id(id)?;
        let to = self.owned_id(into)?;
        if from == to {
            return Err(Error::Invalid("a record cannot merge into itself"));
        }
        let mut db = self.db();
        let tx = db.transaction()?;
        let source = read_record(&tx, &self.origin, from)?;
        check_version(&source, version)?;
        let mut target = read_record(&tx, &self.origin, to)?;
        check_version(&target, into_version)?;
        let moved: Vec<_> = source
            .documents
            .iter()
            .filter(|doc| target.documents.iter().all(|other| other.hash != doc.hash))
            .cloned()
            .collect();
        target.documents.extend(moved);
        relink(&mut target.metadata, id, into);
        links(&mut target.metadata).for_each(|links| links.retain(|link| link != into));
        target.version += 1;
        put(&tx, &self.origin, &target)?;
        drop_record(&tx, &self.origin, from)?;
        self.set_aside(&tx, &source)?;
        for mut record in linking(&tx, &self.origin, id)? {
            relink(&mut record.metadata, id, into);
            record.version += 1;
            put(&tx, &self.origin, &record)?;
        }
        tx.commit()?;
        Ok(target)
    }

    /// Deleted lists the soft-deleted records and files, latest first.
    pub fn deleted(&self, offset: u32) -> Result<Vec<Deleted>> {
        self.read_deleted(
            &self.db(),
            "ORDER BY deletion DESC LIMIT ?1 OFFSET ?2",
            [DELETED_PAGE, offset],
        )
    }

    /// Restore returns a soft-deleted record, or a detached file to its record.
    pub fn restore(&self, deletion: u32) -> Result<Publication> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let removed = self
            .read_deleted(&tx, "WHERE deletion = ?1", [deletion])?
            .into_iter()
            .next()
            .ok_or(Error::NotFound)?
            .publication;
        let mut record = match read_record(&tx, &self.origin, &removed.id) {
            Err(Error::NotFound) => Publication {
                documents: Vec::new(),
                ..removed.clone()
            },
            live => live?,
        };
        for doc in removed.documents {
            add_inventory(&tx, &self.origin, doc.hash)?;
            if record.documents.iter().all(|other| other.hash != doc.hash) {
                record.documents.push(doc);
            }
        }
        record.version += 1;
        put(&tx, &self.origin, &record)?;
        tx.execute("DELETE FROM deleted WHERE deletion = ?1", [deletion])?;
        tx.commit()?;
        Ok(record)
    }

    /// Expire forgets each soft delete that is older than [`KEEP_DELETED`].
    pub fn expire(&self) -> Result<usize> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let expired = tx.execute(
            "DELETE FROM deleted WHERE at <= unixepoch() - ?1",
            [KEEP_DELETED.as_secs() as i64],
        )?;
        tx.commit()?;
        Ok(expired)
    }

    /// Kept lists the files that this library must not erase. It reads both
    /// tables in one statement, so a file that a restore moves is never absent.
    pub fn kept(&self) -> Result<BTreeSet<Digest>> {
        let db = self.db();
        let mut statement = db.prepare(
            "SELECT digest FROM inventory WHERE origin = ?1
             UNION SELECT json_extract(d.value, '$.hash')
             FROM deleted, json_each(deleted.body, '$.documents') d",
        )?;
        statement
            .query_map([&self.origin], |row| row.get::<_, String>(0))?
            .map(|row| {
                row?.parse()
                    .map_err(|_| Error::Invalid("invalid stored digest"))
            })
            .collect()
    }

    /// Log fetch starts a row for a file that a reader requests from `start`, and
    /// returns its number. A request for a later part continues the last row of
    /// that reader and file, because a PDF viewer reads a file in many parts.
    pub fn log_fetch(&self, reader: &Reader, hash: Digest, start: u64) -> Result<i64> {
        let (library, name) = match reader {
            Reader::Library { id, name } => (Some(id), Some(name)),
            Reader::Http => (None, None),
        };
        let db = self.db();
        let hash = hash.to_string();
        let earlier = if start == 0 {
            None
        } else {
            db.query_row(
                "SELECT fetch FROM fetches
                 WHERE library IS ?1 AND digest = ?2 AND at > unixepoch() - ?3
                 ORDER BY fetch DESC LIMIT 1",
                params![library, hash, FETCH_WINDOW.as_secs() as i64],
                |row| row.get(0),
            )
            .optional()?
        };
        if let Some(earlier) = earlier {
            return Ok(earlier);
        }
        db.query_row(
            "INSERT INTO fetches (at, library, name, digest, title, size)
             SELECT unixepoch(), ?1, ?2, ?3, json_extract(r.body, '$.metadata.title'),
                json_extract(f.value, '$.size')
             FROM documents d JOIN records r ON r.rowid = d.record,
                json_each(r.body, '$.documents') f
             WHERE d.digest = ?3 AND json_extract(f.value, '$.hash') = ?3
             ORDER BY r.origin = ?4 DESC, r.origin, r.id LIMIT 1
             RETURNING fetch",
            params![library, name, hash, self.origin],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(Error::NotFound)
    }

    /// Log sent adds to the bytes that a fetch sent.
    pub fn log_sent(&self, fetch: i64, bytes: u64) -> Result<()> {
        self.db().execute(
            "UPDATE fetches SET sent = sent + ?2 WHERE fetch = ?1",
            params![fetch, bytes as i64],
        )?;
        Ok(())
    }

    /// Fetches lists the fetch log, latest first.
    pub fn fetches(&self, limit: u32, offset: u32) -> Result<Vec<Fetch>> {
        let db = self.db();
        let mut statement = db.prepare(
            "SELECT strftime('%FT%TZ', at, 'unixepoch'), library, name, title,
                (SELECT r.origin || '/' || r.id
                 FROM documents d JOIN records r ON r.rowid = d.record
                 WHERE d.digest = fetches.digest
                 ORDER BY r.origin = ?1 DESC, r.origin, r.id LIMIT 1),
                size, sent
             FROM fetches ORDER BY fetch DESC LIMIT ?2 OFFSET ?3",
        )?;
        Ok(statement
            .query_map(params![self.origin, limit, offset], |row| {
                let library: Option<String> = row.get(1)?;
                let name: Option<String> = row.get(2)?;
                Ok(Fetch {
                    at: row.get(0)?,
                    reader: library
                        .zip(name)
                        .map_or(Reader::Http, |(id, name)| Reader::Library { id, name }),
                    title: row.get(3)?,
                    record: row.get(4)?,
                    size: row.get::<_, i64>(5)?.unsigned_abs(),
                    sent: row.get::<_, i64>(6)?.unsigned_abs(),
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn fetch_count(&self) -> Result<u32> {
        Ok(self
            .db()
            .query_row("SELECT count(*) FROM fetches", [], |row| row.get(0))?)
    }

    /// Owner names the record of this library that has the file.
    pub fn owner(&self, hash: Digest) -> Result<Option<String>> {
        owner(&self.db(), &self.origin, hash)
    }

    /// Set aside stores a soft delete. It withdraws each file that no record of
    /// any library uses, and forgets the receipts, so a new deposit is possible.
    fn set_aside(&self, db: &Connection, removed: &Publication) -> Result<u32> {
        db.execute(
            "INSERT INTO deleted (body, at) VALUES (?1, unixepoch())",
            [serde_json::to_string(removed)?],
        )?;
        let deletion = db.query_row("SELECT last_insert_rowid()", [], |row| row.get(0))?;
        let id = format!("{}/{}", self.origin, removed.id);
        for doc in &removed.documents {
            let hash = doc.hash.to_string();
            db.execute(
                "DELETE FROM inventory WHERE origin = ?1 AND digest = ?2
                 AND NOT EXISTS (SELECT 1 FROM documents WHERE digest = ?2)",
                params![self.origin, hash],
            )?;
            db.execute(
                "DELETE FROM receipts WHERE json_extract(body, '$.id') = ?1
                 AND json_extract(body, '$.digest') = ?2",
                params![id, hash],
            )?;
        }
        Ok(deletion)
    }

    fn read_deleted(
        &self,
        db: &Connection,
        tail: &str,
        args: impl rusqlite::Params,
    ) -> Result<Vec<Deleted>> {
        let mut statement = db.prepare(&format!(
            "SELECT deletion, body, strftime('%FT%TZ', at, 'unixepoch'),
                strftime('%FT%TZ', at + {}, 'unixepoch')
             FROM deleted {tail}",
            KEEP_DELETED.as_secs()
        ))?;
        statement
            .query_map(args, |row| {
                Ok((
                    row.get(0)?,
                    row.get::<_, String>(1)?,
                    row.get(2)?,
                    row.get(3)?,
                ))
            })?
            .map(|row| {
                let (deletion, body, deleted_at, erased_after) = row?;
                let publication: Publication = serde_json::from_str(&body)?;
                Ok(Deleted {
                    deletion,
                    qualified_id: format!("{}/{}", self.origin, publication.id),
                    deleted_at,
                    erased_after,
                    publication,
                })
            })
            .collect()
    }

    pub fn installed_hashes(&self) -> Result<BTreeSet<Digest>> {
        let db = self.db();
        let mut statement = db.prepare("SELECT DISTINCT digest FROM snapshots")?;
        statement
            .query_map([], |row| row.get::<_, String>(0))?
            .map(|row| {
                row?.parse()
                    .map_err(|_| Error::Invalid("invalid installed digest"))
            })
            .collect()
    }

    pub fn installed(&self, origin: &str, kind: &str) -> Result<Option<Digest>> {
        self.db()
            .query_row(
                "SELECT digest FROM snapshots WHERE origin = ?1 AND kind = ?2",
                params![origin, kind],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .map(|hash| {
                hash.parse()
                    .map_err(|_| Error::Invalid("invalid installed digest"))
            })
            .transpose()
    }

    pub fn clear_snapshot(&self, origin: &str, kind: &str) -> Result<()> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let installed = tx.execute(
            "DELETE FROM snapshots WHERE origin = ?1 AND kind = ?2",
            params![origin, kind],
        )?;
        if installed != 0 {
            match kind {
                "catalog" => {
                    tx.execute("DELETE FROM records WHERE origin = ?1", [origin])?;
                }
                "inventory" => {
                    tx.execute("DELETE FROM inventory WHERE origin = ?1", [origin])?;
                }
                _ => return Err(Error::Invalid("invalid snapshot kind")),
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn import(&self, origin: &str, digest: Digest, dataset: Dataset) -> Result<()> {
        let kind = dataset.kind();
        let mut db = self.db();
        let tx = db.transaction()?;
        match dataset {
            Dataset::Catalog(records) => {
                tx.execute("DELETE FROM records WHERE origin = ?1", [origin])?;
                records
                    .iter()
                    .try_for_each(|record| put(&tx, origin, record))?;
            }
            Dataset::Inventory(hashes) => {
                tx.execute("DELETE FROM inventory WHERE origin = ?1", [origin])?;
                hashes
                    .into_iter()
                    .try_for_each(|hash| add_inventory(&tx, origin, hash))?;
            }
        }
        tx.execute(
            "INSERT OR REPLACE INTO snapshots VALUES (?1, ?2, ?3)",
            params![origin, kind, digest.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn rebuild_index(&self) -> Result<()> {
        let mut db = self.db();
        let tx = db.transaction()?;
        tx.execute_batch(
            "
            DROP TRIGGER IF EXISTS remove_index;
            DROP TABLE IF EXISTS search;
            CREATE VIRTUAL TABLE search USING fts5(title, metadata, identifiers);
            CREATE TRIGGER remove_index AFTER DELETE ON records
            BEGIN
                DELETE FROM search WHERE rowid = old.rowid;
            END;
            INSERT OR IGNORE INTO added SELECT origin, id, unixepoch() FROM records;
        ",
        )?;
        {
            let mut statement = tx.prepare("SELECT rowid, body FROM records")?;
            let mut rows = statement.query([])?;
            while let Some(row) = rows.next()? {
                let body: String = row.get(1)?;
                index(&tx, row.get(0)?, &serde_json::from_str(&body)?)?;
            }
        }
        tx.pragma_update(None, "user_version", INDEX_VERSION)?;
        tx.commit()?;
        Ok(())
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", content = "entries", rename_all = "snake_case")]
pub enum Dataset {
    Catalog(Vec<Publication>),
    Inventory(Vec<Digest>),
}

impl Dataset {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Catalog(_) => "catalog",
            Self::Inventory(_) => "inventory",
        }
    }
}

pub fn page_limit(query: &Search) -> u32 {
    query.limit.unwrap_or(50).clamp(1, 100)
}

fn phrase(text: &str) -> String {
    format!("\"{}\"", text.replace('"', "\"\""))
}

fn first_page(query: &Search) -> Search {
    Search {
        offset: 0,
        ..query.clone()
    }
}

fn text_filter(query: &Search) -> Result<Option<String>> {
    let terms = query
        .q
        .as_deref()
        .map(search_terms)
        .transpose()?
        .filter(|terms| !terms.is_empty());
    let identifier = query
        .identifier
        .as_deref()
        .filter(|id| !id.trim().is_empty())
        .map(|id| format!("identifiers : {}", phrase(id)));
    Ok(match (terms, identifier) {
        (Some(terms), Some(id)) => Some(format!("{terms} AND {id}")),
        (terms, id) => terms.or(id),
    })
}

/// Search terms match as prefixes. A quoted phrase matches exactly.
fn search_terms(text: &str) -> Result<String> {
    if text.len() > 1024 || !text.matches('"').count().is_multiple_of(2) {
        return Err(Error::Invalid("invalid search phrase"));
    }
    let terms: Vec<_> = text
        .split('"')
        .enumerate()
        .flat_map(|(index, part)| {
            if index % 2 == 0 {
                part.split_whitespace()
                    .filter(|term| term.contains(char::is_alphanumeric))
                    .map(|term| format!("{}*", phrase(term)))
                    .collect()
            } else if part.contains(char::is_alphanumeric) {
                vec![phrase(part)]
            } else {
                Vec::new()
            }
        })
        .collect();
    Ok(terms.join(" AND "))
}

pub fn validate_metadata(meta: &Metadata) -> Result<()> {
    if meta.title.trim().is_empty() || meta.kind.trim().is_empty() {
        return Err(Error::Invalid("title and kind are required"));
    }
    if serde_json::to_vec(meta)?.len() > library_client::METADATA_LIMIT {
        return Err(Error::Invalid("metadata is too large"));
    }
    for link in [
        &meta.edition_of,
        &meta.supersedes,
        &meta.amends,
        &meta.corrects,
        &meta.same_edition_as,
    ]
    .into_iter()
    .flatten()
    {
        split_id(link)?;
    }
    Ok(())
}

pub fn valid_record_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}

fn split_id(id: &str) -> Result<(&str, &str)> {
    id.split_once('/')
        .filter(|(origin, id)| iroh::EndpointId::from_z32(origin).is_ok() && valid_record_id(id))
        .ok_or(Error::Invalid("expected a qualified record ID"))
}

fn read_record(db: &Connection, origin: &str, id: &str) -> Result<Publication> {
    let body: String = db
        .query_row(
            "SELECT body FROM records WHERE origin = ?1 AND id = ?2",
            params![origin, id],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(Error::NotFound)?;
    Ok(serde_json::from_str(&body)?)
}

fn check_version(record: &Publication, version: u64) -> Result<()> {
    if record.version != version {
        return Err(Error::Conflict);
    }
    Ok(())
}

fn drop_record(db: &Connection, origin: &str, id: &str) -> Result<()> {
    db.execute(
        "DELETE FROM records WHERE origin = ?1 AND id = ?2",
        params![origin, id],
    )?;
    Ok(())
}

fn owner(db: &Connection, origin: &str, hash: Digest) -> Result<Option<String>> {
    Ok(db
        .query_row(
            "SELECT r.id FROM documents d JOIN records r ON r.rowid = d.record
             WHERE r.origin = ?1 AND d.digest = ?2 LIMIT 1",
            params![origin, hash.to_string()],
            |row| row.get(0),
        )
        .optional()?)
}

/// Linking reads the records that link to a qualified ID.
fn linking(db: &Connection, origin: &str, id: &str) -> Result<Vec<Publication>> {
    let mut statement =
        db.prepare("SELECT body FROM records WHERE origin = ?1 AND instr(body, ?2) > 0")?;
    let records = statement
        .query_map([origin, id], |row| row.get::<_, String>(0))?
        .map(|body| Ok(serde_json::from_str(&body?)?))
        .collect::<Result<Vec<Publication>>>()?;
    Ok(records
        .into_iter()
        .filter_map(|mut record| {
            let linked =
                links(&mut record.metadata).any(|links| links.iter().any(|link| link == id));
            linked.then_some(record)
        })
        .collect())
}

fn links(meta: &mut Metadata) -> impl Iterator<Item = &mut Vec<String>> {
    [
        &mut meta.edition_of,
        &mut meta.supersedes,
        &mut meta.amends,
        &mut meta.corrects,
        &mut meta.same_edition_as,
    ]
    .into_iter()
}

fn relink(meta: &mut Metadata, from: &str, to: &str) {
    for links in links(meta) {
        if links.iter().any(|link| link == to) {
            links.retain(|link| link != from);
        } else {
            links
                .iter_mut()
                .filter(|link| *link == from)
                .for_each(|link| to.clone_into(link));
        }
    }
}

fn put(db: &Connection, origin: &str, record: &Publication) -> Result<()> {
    drop_record(db, origin, &record.id)?;
    db.execute(
        "INSERT INTO records (origin, id, kind, body) VALUES (?1, ?2, ?3, ?4)",
        params![
            origin,
            record.id,
            record.metadata.kind,
            serde_json::to_string(record)?
        ],
    )?;
    let row = db.last_insert_rowid();
    db.execute(
        "INSERT OR IGNORE INTO added VALUES (?1, ?2, unixepoch())",
        params![origin, record.id],
    )?;
    for doc in &record.documents {
        db.execute(
            "INSERT INTO documents VALUES (?1, ?2, ?3)",
            params![row, doc.hash.to_string(), doc.media_type.media_type()],
        )?;
    }
    index(db, row, record)
}

fn index(db: &Connection, row: i64, record: &Publication) -> Result<()> {
    let meta = &record.metadata;
    let identifiers = meta
        .identifiers
        .iter()
        .map(|id| format!("{} {}", id.scheme, id.value))
        .collect::<Vec<_>>()
        .join("\n");
    let text = [
        &meta.kind,
        &meta.publisher,
        &meta.edition,
        &meta.published,
        &meta.language,
        &meta.description,
        &meta.notes,
    ]
    .into_iter()
    .chain(&meta.authors)
    .chain(&meta.tags)
    .chain(record.documents.iter().map(|doc| &doc.filename))
    .map(String::as_str)
    .collect::<Vec<_>>()
    .join("\n");
    db.execute(
        "INSERT INTO search(rowid, title, metadata, identifiers) VALUES (?1, ?2, ?3, ?4)",
        params![row, meta.title, text, identifiers],
    )?;
    Ok(())
}

fn add_inventory(db: &Connection, origin: &str, hash: Digest) -> Result<()> {
    db.execute(
        "INSERT OR IGNORE INTO inventory VALUES (?1, ?2)",
        params![origin, hash.to_string()],
    )?;
    Ok(())
}

fn fingerprint(upload: &Upload, doc: &Document) -> Result<String> {
    Ok(Digest::of(&serde_json::to_vec(&(upload, doc))?).to_string())
}

fn receipt(
    db: &Connection,
    writer: &str,
    request: &str,
    fingerprint: &str,
) -> Result<Option<Receipt>> {
    let row: Option<(String, String)> = db
        .query_row(
            "SELECT fingerprint, body FROM receipts WHERE writer = ?1 AND request = ?2",
            params![writer, request],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    row.map(|(previous, body)| {
        if previous != fingerprint {
            return Err(Error::Conflict);
        }
        Ok(serde_json::from_str(&body)?)
    })
    .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin() -> String {
        iroh::SecretKey::from_bytes(&[7; 32]).public().to_z32()
    }

    fn add(catalog: &Catalog, id: &str, title: &str, kind: &str, description: &str) {
        let record = Publication {
            id: id.to_owned(),
            version: 1,
            metadata: Metadata {
                title: title.to_owned(),
                kind: kind.to_owned(),
                description: description.to_owned(),
                ..Metadata::default()
            },
            documents: Vec::new(),
        };
        put(&catalog.db(), &catalog.origin, &record).unwrap();
    }

    fn titles(catalog: &Catalog, q: &str) -> Vec<String> {
        let query = Search {
            q: Some(q.to_owned()),
            ..Search::default()
        };
        catalog
            .search(&query, &BTreeSet::new(), Sort::Relevance)
            .unwrap()
            .into_iter()
            .map(|(_, record)| record.metadata.title)
            .collect()
    }

    fn sample(path: &Path) -> Catalog {
        let catalog = Catalog::open(path, origin()).unwrap();
        add(
            &catalog,
            "1",
            "A survey",
            "paper",
            "Compares consensus protocols.",
        );
        add(&catalog, "2", "Zebra consensus", "Book", "");
        add(&catalog, "3", "Gardens", "book", "");
        catalog
    }

    #[test]
    fn a_title_match_ranks_above_a_description_match() {
        let dir = tempfile::tempdir().unwrap();
        let catalog = sample(&dir.path().join("db"));
        assert_eq!(
            titles(&catalog, "consensus"),
            ["Zebra consensus", "A survey"]
        );
    }

    #[test]
    fn a_word_matches_as_a_prefix_and_a_quoted_phrase_does_not() {
        let dir = tempfile::tempdir().unwrap();
        let catalog = sample(&dir.path().join("db"));
        assert_eq!(titles(&catalog, "gard"), ["Gardens"]);
        assert!(titles(&catalog, "\"gard\"").is_empty());
        assert_eq!(titles(&catalog, "gard — &"), ["Gardens"]);
    }

    #[test]
    fn kinds_count_without_regard_to_case_or_the_kind_filter() {
        let dir = tempfile::tempdir().unwrap();
        let catalog = sample(&dir.path().join("db"));
        let query = Search {
            kind: Some("paper".to_owned()),
            ..Search::default()
        };
        let kinds = catalog.kinds(&query, &BTreeSet::new()).unwrap();
        assert_eq!(kinds, [("book".to_owned(), 2), ("paper".to_owned(), 1)]);
        assert_eq!(catalog.total(&query, &BTreeSet::new()).unwrap(), 1);
    }

    #[test]
    fn an_index_from_an_older_release_is_rebuilt_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        sample(&path)
            .db()
            .execute_batch(
                "DROP TABLE search; DROP TABLE added; PRAGMA user_version = 0;
                CREATE VIRTUAL TABLE search USING fts5(metadata, identifiers);",
            )
            .unwrap();
        let catalog = Catalog::open(&path, origin()).unwrap();
        assert_eq!(titles(&catalog, "gardens"), ["Gardens"]);
    }

    fn file(name: &str) -> Document {
        Document {
            hash: Digest::of(name.as_bytes()),
            filename: name.to_owned(),
            size: 1,
            media_type: library_client::Format::Pdf,
        }
    }

    /// Shelve adds a record with files, and returns its qualified ID.
    fn shelve(catalog: &Catalog, id: &str, files: &[&str], same_edition_as: &[&str]) -> String {
        let record = Publication {
            id: id.to_owned(),
            version: 1,
            metadata: Metadata {
                title: id.to_owned(),
                kind: "book".to_owned(),
                same_edition_as: same_edition_as.iter().map(|&id| id.to_owned()).collect(),
                ..Metadata::default()
            },
            documents: files.iter().map(|name| file(name)).collect(),
        };
        put(&catalog.db(), &catalog.origin, &record).unwrap();
        for doc in &record.documents {
            catalog.retain(doc.hash).unwrap();
        }
        format!("{}/{id}", catalog.origin)
    }

    fn empty() -> (tempfile::TempDir, Catalog) {
        let dir = tempfile::tempdir().unwrap();
        let catalog = Catalog::open(&dir.path().join("db"), origin()).unwrap();
        (dir, catalog)
    }

    fn age(catalog: &Catalog, days: u32) {
        catalog
            .db()
            .execute("UPDATE deleted SET at = at - ?1 * 86400", [days])
            .unwrap();
    }

    #[test]
    fn a_deleted_file_is_withdrawn_but_kept_until_it_expires() {
        let (_dir, catalog) = empty();
        let id = shelve(&catalog, "a", &["a.pdf"], &[]);
        let hash = file("a.pdf").hash;
        catalog.delete(&id, 1).unwrap();
        assert!(!catalog.has(hash).unwrap());
        assert!(matches!(catalog.show(&id), Err(Error::NotFound)));

        age(&catalog, 29);
        assert_eq!(catalog.expire().unwrap(), 0);
        assert!(catalog.kept().unwrap().contains(&hash));
        age(&catalog, 1);
        assert_eq!(catalog.expire().unwrap(), 1);
        assert!(catalog.kept().unwrap().is_empty());
    }

    #[test]
    fn a_restore_returns_the_record_and_its_file() {
        let (_dir, catalog) = empty();
        let id = shelve(&catalog, "a", &["a.pdf"], &[]);
        let deletion = catalog.delete(&id, 1).unwrap().deletion;
        let restored = catalog.restore(deletion).unwrap();
        assert_eq!(restored.documents, [file("a.pdf")]);
        assert!(catalog.has(file("a.pdf").hash).unwrap());
        assert!(catalog.deleted(0).unwrap().is_empty());
        assert!(matches!(catalog.restore(deletion), Err(Error::NotFound)));
    }

    #[test]
    fn a_detached_file_returns_to_its_record() {
        let (_dir, catalog) = empty();
        let id = shelve(&catalog, "a", &["a.pdf", "b.pdf"], &[]);
        let hash = file("b.pdf").hash;
        let record = catalog.detach(&id, hash, 1).unwrap();
        assert_eq!(record.documents, [file("a.pdf")]);
        assert!(!catalog.has(hash).unwrap());
        assert!(catalog.detach(&id, file("a.pdf").hash, 2).is_err());

        let deletion = catalog.deleted(0).unwrap()[0].deletion;
        let record = catalog.restore(deletion).unwrap();
        assert_eq!(record.documents, [file("a.pdf"), file("b.pdf")]);
    }

    #[test]
    fn a_merge_moves_the_files_and_the_links() {
        let (_dir, catalog) = empty();
        let from = shelve(&catalog, "from", &["b.epub"], &[]);
        let into = shelve(&catalog, "into", &["a.pdf"], &[&from]);
        let other = shelve(&catalog, "other", &["c.pdf"], &[&from]);
        let merged = catalog.merge(&from, 1, &into, 1).unwrap();
        assert_eq!(merged.documents, [file("a.pdf"), file("b.epub")]);
        assert!(merged.metadata.same_edition_as.is_empty());
        let (_, other) = catalog.show(&other).unwrap();
        assert_eq!(other.metadata.same_edition_as, [into]);
        assert!(matches!(catalog.show(&from), Err(Error::NotFound)));

        // The file stays when the soft delete of the merged record expires.
        age(&catalog, 30);
        catalog.expire().unwrap();
        assert!(catalog.has(file("b.epub").hash).unwrap());
        assert!(catalog.kept().unwrap().contains(&file("b.epub").hash));
    }

    #[test]
    fn a_later_part_continues_the_fetch_of_the_same_reader() {
        let (_dir, catalog) = empty();
        shelve(&catalog, "a", &["a.pdf"], &[]);
        let hash = file("a.pdf").hash;
        let bob = Reader::Library {
            id: "bob-id".to_owned(),
            name: "bob".to_owned(),
        };
        let first = catalog.log_fetch(&Reader::Http, hash, 0).unwrap();
        let other = catalog.log_fetch(&bob, hash, 0).unwrap();
        assert_eq!(catalog.log_fetch(&Reader::Http, hash, 9).unwrap(), first);
        assert_eq!(catalog.log_fetch(&bob, hash, 9).unwrap(), other);
        assert!(catalog.log_fetch(&Reader::Http, hash, 0).unwrap() > other);
        assert_eq!(catalog.fetch_count().unwrap(), 3);
    }

    #[test]
    fn a_fetch_stays_in_the_log_after_its_record_is_deleted() {
        let (_dir, catalog) = empty();
        let id = shelve(&catalog, "a", &["a.pdf"], &[]);
        let fetch = catalog
            .log_fetch(&Reader::Http, file("a.pdf").hash, 0)
            .unwrap();
        catalog.log_sent(fetch, 3).unwrap();
        catalog.log_sent(fetch, 4).unwrap();
        let before = catalog.fetches(10, 0).unwrap().remove(0);
        assert_eq!((before.record, before.sent), (Some(id.clone()), 7));
        catalog.delete(&id, 1).unwrap();
        let after = catalog.fetches(10, 0).unwrap().remove(0);
        assert_eq!((after.record, after.title), (None, before.title));
    }
}
