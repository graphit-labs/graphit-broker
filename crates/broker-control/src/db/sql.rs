//! Portable statements, values and rows.
use crate::error::Error;
use broker_store::schema::Dialect;
use std::sync::OnceLock;

/// One statement written once with `$1..$N` placeholders. `mysql` replaces the text where
/// MySQL/MariaDB syntax differs (upserts); its placeholders are still `$N`.
///
/// Declare statements as `static` so each dialect's rewrite is computed once and cached.
pub struct Sql {
    portable: &'static str,
    mysql: Option<&'static str>,
    sqlite_text: OnceLock<String>,
    mysql_text: OnceLock<(String, Vec<usize>)>,
}
impl Sql {
    pub const fn new(portable: &'static str) -> Self {
        Self {
            portable,
            mysql: None,
            sqlite_text: OnceLock::new(),
            mysql_text: OnceLock::new(),
        }
    }
    pub const fn with_mysql(portable: &'static str, mysql: &'static str) -> Self {
        Self {
            portable,
            mysql: Some(mysql),
            sqlite_text: OnceLock::new(),
            mysql_text: OnceLock::new(),
        }
    }
    /// The dialect text and, for MySQL, the parameter index bound at each `?`.
    pub(crate) fn text(
        &'static self,
        dialect: Dialect,
    ) -> (&'static str, Option<&'static [usize]>) {
        match dialect {
            Dialect::Postgres => (self.portable, None),
            Dialect::Sqlite => (self.sqlite_text.get_or_init(|| sqlite(self.portable)), None),
            Dialect::Mysql => {
                let (text, order) = self
                    .mysql_text
                    .get_or_init(|| mysql(self.mysql.unwrap_or(self.portable)));
                (text, Some(order))
            }
        }
    }
}
impl std::fmt::Debug for Sql {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.portable)
    }
}

/// Calls `placeholder(n)` for every `$n` outside quotes and comments, copying everything else.
fn rewrite(sql: &str, mut placeholder: impl FnMut(&mut String, usize)) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut chars = sql.char_indices().peekable();
    while let Some((_, c)) = chars.next() {
        match c {
            '\'' | '"' | '`' => {
                out.push(c);
                // A doubled quote inside a quoted run is an escape; the loop re-enters it.
                for (_, inner) in chars.by_ref() {
                    out.push(inner);
                    if inner == c {
                        break;
                    }
                }
            }
            '-' if chars.peek().is_some_and(|(_, next)| *next == '-') => {
                out.push(c);
                for (_, inner) in chars.by_ref() {
                    out.push(inner);
                    if inner == '\n' {
                        break;
                    }
                }
            }
            '$' if chars.peek().is_some_and(|(_, next)| next.is_ascii_digit()) => {
                let mut index = 0usize;
                while let Some((_, digit)) = chars.next_if(|(_, next)| next.is_ascii_digit()) {
                    index = index * 10 + digit.to_digit(10).unwrap_or(0) as usize;
                }
                placeholder(&mut out, index);
            }
            _ => out.push(c),
        }
    }
    out
}

/// `$N` becomes `?N`; row locks (and `SKIP LOCKED`) do not exist in SQLite (`BEGIN IMMEDIATE`
/// already serialises).
fn sqlite(sql: &str) -> String {
    static FOR_UPDATE: OnceLock<regex::Regex> = OnceLock::new();
    let text = rewrite(sql, |out, index| {
        out.push('?');
        out.push_str(&index.to_string());
    });
    FOR_UPDATE
        .get_or_init(|| {
            regex::Regex::new(r"(?i)\s+FOR\s+UPDATE(\s+OF\s+\w+(\s*,\s*\w+)*)?(\s+SKIP\s+LOCKED)?")
                .unwrap()
        })
        .replace_all(&text, "")
        .into_owned()
}

/// `$N` becomes `?`; the returned order lists the zero-based parameter for each `?`.
fn mysql(sql: &str) -> (String, Vec<usize>) {
    let mut order = Vec::new();
    let text = rewrite(sql, |out, index| {
        out.push('?');
        order.push(index.saturating_sub(1));
    });
    (text, order)
}

/// A bound or decoded SQL value. Booleans are stored as 0/1 integers.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum Value {
    Int(i64),
    Text(String),
    /// A binary column (`ColumnType::Blob`).
    Bytes(Vec<u8>),
    #[default]
    Null,
}
impl From<Vec<u8>> for Value {
    fn from(value: Vec<u8>) -> Self {
        Self::Bytes(value)
    }
}
impl From<i64> for Value {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}
impl From<i32> for Value {
    fn from(value: i32) -> Self {
        Self::Int(value.into())
    }
}
impl From<bool> for Value {
    fn from(value: bool) -> Self {
        Self::Int(value.into())
    }
}
impl From<String> for Value {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}
impl From<&str> for Value {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}
impl From<&String> for Value {
    fn from(value: &String) -> Self {
        Self::Text(value.clone())
    }
}
impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(value: Option<T>) -> Self {
        value.map_or(Self::Null, Into::into)
    }
}

/// One result row, addressed by column position.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Row(pub(crate) Vec<Value>);
fn corrupt() -> Error {
    Error::internal("corrupt_row", "stored value has an unexpected type")
}
impl Row {
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn get(&self, index: usize) -> Result<&Value, Error> {
        self.0.get(index).ok_or_else(corrupt)
    }
    pub fn into_values(self) -> Vec<Value> {
        self.0
    }
    pub fn int(&self, index: usize) -> Result<i64, Error> {
        self.opt_int(index)?.ok_or_else(corrupt)
    }
    pub fn opt_int(&self, index: usize) -> Result<Option<i64>, Error> {
        match self.get(index)? {
            Value::Int(value) => Ok(Some(*value)),
            Value::Null => Ok(None),
            Value::Text(_) | Value::Bytes(_) => Err(corrupt()),
        }
    }
    pub fn bool(&self, index: usize) -> Result<bool, Error> {
        match self.int(index)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(corrupt()),
        }
    }
    pub fn text(&self, index: usize) -> Result<&str, Error> {
        self.opt_text(index)?.ok_or_else(corrupt)
    }
    pub fn opt_text(&self, index: usize) -> Result<Option<&str>, Error> {
        match self.get(index)? {
            Value::Text(value) => Ok(Some(value)),
            Value::Null => Ok(None),
            Value::Int(_) | Value::Bytes(_) => Err(corrupt()),
        }
    }
    pub fn bytes(&self, index: usize) -> Result<&[u8], Error> {
        match self.get(index)? {
            Value::Bytes(value) => Ok(value),
            _ => Err(corrupt()),
        }
    }
    /// Moves a text column out, leaving NULL behind.
    pub fn take_text(&mut self, index: usize) -> Result<String, Error> {
        match self.0.get_mut(index).map(std::mem::take) {
            Some(Value::Text(value)) => Ok(value),
            _ => Err(corrupt()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_are_rewritten_outside_quotes_and_comments() {
        let sql = "SELECT '$1', \"a$2\", `$3` -- $4\n FROM t WHERE a=$2 AND b=$1 OR c=$1 AND d=$10";
        assert_eq!(
            sqlite(sql),
            "SELECT '$1', \"a$2\", `$3` -- $4\n FROM t WHERE a=?2 AND b=?1 OR c=?1 AND d=?10"
        );
        let (text, order) = mysql(sql);
        assert_eq!(
            text,
            "SELECT '$1', \"a$2\", `$3` -- $4\n FROM t WHERE a=? AND b=? OR c=? AND d=?"
        );
        assert_eq!(order, [1, 0, 0, 9]);
        assert_eq!(
            sqlite("SELECT 'it''s $1' WHERE x=$1"),
            "SELECT 'it''s $1' WHERE x=?1"
        );
    }

    #[test]
    fn sqlite_drops_row_locks() {
        assert_eq!(
            sqlite("SELECT a FROM t s WHERE id=$1 FOR UPDATE OF s"),
            "SELECT a FROM t s WHERE id=?1"
        );
        assert_eq!(sqlite("SELECT a FROM t\n  for update"), "SELECT a FROM t");
        assert_eq!(
            sqlite("SELECT a FROM t WHERE id=$1 FOR UPDATE SKIP LOCKED"),
            "SELECT a FROM t WHERE id=?1"
        );
    }

    #[test]
    fn statements_cache_each_dialect() {
        static UPSERT: Sql = Sql::with_mysql(
            "INSERT INTO t(a) VALUES($1) ON CONFLICT(a) DO NOTHING",
            "INSERT INTO t(a) VALUES($1) ON DUPLICATE KEY UPDATE a=VALUES(a)",
        );
        let (first, _) = UPSERT.text(Dialect::Sqlite);
        let (second, _) = UPSERT.text(Dialect::Sqlite);
        assert!(std::ptr::eq(first, second));
        assert_eq!(
            UPSERT.text(Dialect::Mysql),
            (
                "INSERT INTO t(a) VALUES(?) ON DUPLICATE KEY UPDATE a=VALUES(a)",
                Some(&[0usize][..])
            )
        );
        assert_eq!(UPSERT.text(Dialect::Postgres).0, UPSERT.portable);
    }

    #[test]
    fn rows_decode_typed_columns() {
        let mut row = Row(vec![Value::Int(1), Value::Text("x".into()), Value::Null]);
        assert!(row.bool(0).unwrap());
        assert_eq!(row.text(1).unwrap(), "x");
        assert_eq!(row.opt_text(2).unwrap(), None);
        assert_eq!(row.opt_int(2).unwrap(), None);
        assert!(row.int(1).is_err());
        assert!(row.text(3).is_err());
        assert_eq!(row.take_text(1).unwrap(), "x");
        assert_eq!(Value::from(None::<i64>), Value::Null);
        assert_eq!(Value::from(Some("a")), Value::Text("a".into()));
        let row = Row(vec![Value::Bytes(vec![1, 2]), Value::Text("x".into())]);
        assert_eq!(row.bytes(0).unwrap(), [1, 2]);
        assert!(row.bytes(1).is_err());
        assert!(row.text(0).is_err());
        assert!(row.int(0).is_err());
    }
}
