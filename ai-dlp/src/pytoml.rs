//! TOML as Python's `tomllib` reads it, and the values it gives as Python compares and shows
//! them: for the files 0.6.0 checks with `tomllib` (gitleaks.toml).
//! Nothing here reads a file or the environment: the caller has the bytes.

use crate::py;

/// `path.read_text(encoding="utf-8")` of the bytes `raw`: strict UTF-8, then universal
/// newlines (`\r\n` and a lone `\r` read as `\n`). Err is Python's message.
pub fn read_text(raw: &[u8]) -> Result<String, String> {
    match std::str::from_utf8(raw) {
        Ok(text) => Ok(text.replace("\r\n", "\n").replace('\r', "\n")),
        Err(e) => Err(utf8_error(raw, &e)),
    }
}

/// The deepest value [`loads`] returns: tables and arrays inside each other, the document
/// counted. What goes through one afterwards (comparing, showing, dropping it) recurses at
/// most this far.
pub const MAX_DEPTH: usize = 100;

/// The deepest value the parser can build. Its caps (toml_edit 0.22, `RecursionCheck`,
/// `LIMIT` 80) are one by one: at most 79 parts in a key or a table header, and 79 arrays and
/// inline tables inside each other. So: the document (1); a header's parts, each at most an
/// array and its table (2 x 79); the tables of the key's parts but the last, which names the
/// value (78); then 79 inline tables, each with those of its own key (79 x 79).
const PARSER_DEPTH: usize = 1 + 2 * 79 + 78 + 79 * 79;

/// The stack of the thread that parses: 40 KiB for each of [`PARSER_DEPTH`] levels (252 MiB).
/// The deepest document took about 8 KiB a level in a debug build and 3 KiB in a release one
/// (`the_deepest_document` below runs it in a quarter of this). Only the pages used are ever
/// allocated.
const STACK: usize = PARSER_DEPTH * (40 << 10);

/// Why [`loads`] gives no document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadError {
    /// The text is not valid TOML (or is refused, see [`loads`]).
    Invalid(String),
    /// The text could not be parsed at all: nothing is known about it.
    Unchecked(String),
}

impl LoadError {
    /// `not valid TOML (<why>)` as 0.6.0 says it, or `could not be checked (<why>)`, with the
    /// reason cut to 120 characters.
    pub fn verdict(&self) -> String {
        let (what, why) = match self {
            LoadError::Invalid(why) => ("not valid TOML", why),
            LoadError::Unchecked(why) => ("could not be checked", why),
        };
        let why = String::from_utf8_lossy(py::chars(why, 120)).into_owned();
        format!("{what} ({why})")
    }
}

/// The reason alone; one that could not be checked says so.
impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::Invalid(why) => f.write_str(why),
            LoadError::Unchecked(why) => write!(f, "could not be checked ({why})"),
        }
    }
}

/// A message about the text itself.
impl From<String> for LoadError {
    fn from(why: String) -> LoadError {
        LoadError::Invalid(why)
    }
}

/// `tomllib.loads(text)`: `\r\n` is a line end and a lone `\r` is not; a byte order mark is a
/// character, which tomllib refuses. Err is the parser's message on one line, with where.
///
/// Refused although tomllib takes them: an integer beyond 64 bits, a float that overflows, a
/// value deeper than [`MAX_DEPTH`] (or than the parser's own caps), and a key the parser
/// marks its own dates with.
///
/// The parser, the conversion and the drop of what they build all recurse, and a stack
/// overflow ends the process. They run on a thread of their own, whose stack holds the
/// deepest value the parser can build; a deeper one than [`MAX_DEPTH`] is dropped there, so
/// the caller's stack never sees it.
pub fn loads(text: &str) -> Result<toml::Table, LoadError> {
    let text = text.replace("\r\n", "\n");
    if text.starts_with('\u{feff}') {
        return Err("Invalid statement (at line 1, column 1)".to_string().into());
    }
    // tomllib takes a `\r` nowhere; the parser would take one the replacement put before a
    // `\n` (`\r\r\n`) as a line end.
    if let Some(at) = text.find('\r') {
        let line = text[..at].matches('\n').count() + 1;
        return Err(format!("Found invalid character '\\r' (at line {line})").into());
    }
    if names_private_key(&text) {
        return Err(format!("the key {PRIVATE_KEY} is reserved").into());
    }
    on_big_stack(|| {
        let doc = text
            .parse::<toml::Table>()
            .map_err(|e| toml_error(&text, &e))?;
        check_values(&doc)?;
        Ok(doc)
    })
}

/// Runs `parse` on a thread with [`STACK`]. A thread that cannot be made, or a panic there,
/// leaves the text unchecked: the caller counts it as refused, and does not call it invalid.
fn on_big_stack<T: Send>(parse: impl FnOnce() -> Result<T, String> + Send) -> Result<T, LoadError> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("toml".to_string())
            .stack_size(STACK)
            .spawn_scoped(scope, parse)
            .map_err(|e| LoadError::Unchecked(format!("no thread to parse it: {e}")))?
            .join()
            .map_err(|_| LoadError::Unchecked("the parser failed".to_string()))?
            .map_err(LoadError::Invalid)
    })
}

/// Refuses what the parser takes and tomllib does not, at any depth: a date in year 0 and a
/// time with second 60 (the rest of the two grammars agree); and a value deeper than
/// [`MAX_DEPTH`]. Goes through the values with a list, not by recursion.
fn check_values(doc: &toml::Table) -> Result<(), String> {
    let mut todo: Vec<(&toml::Value, usize)> = doc.values().map(|v| (v, 2)).collect();
    while let Some((value, depth)) = todo.pop() {
        match value {
            toml::Value::Array(_) | toml::Value::Table(_) if depth > MAX_DEPTH => {
                return Err(format!("nested deeper than {MAX_DEPTH} levels"));
            }
            toml::Value::Array(items) => todo.extend(items.iter().map(|v| (v, depth + 1))),
            toml::Value::Table(items) => todo.extend(items.values().map(|v| (v, depth + 1))),
            toml::Value::Datetime(d)
                if d.date.is_some_and(|d| d.year == 0) || d.time.is_some_and(|t| t.second > 59) =>
            {
                return Err(format!("Invalid date or datetime {d}"));
            }
            _ => {}
        }
    }
    Ok(())
}

/// The key of the table the toml crate passes a date as: a table in the text with this key
/// would be read as a date.
const PRIVATE_KEY: &str = "$__toml_private_datetime";

/// Whether `text` holds [`PRIVATE_KEY`], plain or with characters as `\uXXXX` or `\UXXXXXXXX`
/// escapes. Every such escape is read, whatever is around it: text that only looks like one
/// (in a literal string) is refused too, and no key is missed.
fn names_private_key(text: &str) -> bool {
    let mut plain = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('\\') {
        plain.push_str(&rest[..at]);
        rest = &rest[at..];
        let digits = match rest.as_bytes().get(1) {
            Some(b'u') => 4,
            Some(b'U') => 8,
            _ => 0,
        };
        let escaped = rest
            .get(2..2 + digits)
            .filter(|_| digits > 0)
            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
            .and_then(char::from_u32);
        let len = match escaped {
            Some(c) => {
                plain.push(c);
                2 + digits
            }
            None => {
                plain.push('\\');
                1
            }
        };
        rest = &rest[len..];
    }
    plain.push_str(rest);
    plain.contains(PRIVATE_KEY)
}

/// `doc.get("rules", [])` taken as a list of rules (dicts), or the error Python raises
/// when it is not one: iterating a number is a TypeError, and `.get` on anything but a
/// dict (a table's keys and a string's characters are strings) an AttributeError.
pub fn rule_tables(doc: &toml::Table) -> Result<Vec<&toml::Table>, String> {
    rule_items(doc)?.into_iter().collect()
}

/// [`rule_tables`] one by one: each rule, or the error Python raises when it comes to it.
pub fn rule_items(doc: &toml::Table) -> Result<Vec<Result<&toml::Table, String>>, String> {
    let no_get = |name: &str| format!("'{name}' object has no attribute 'get'");
    match doc.get("rules") {
        None => Ok(Vec::new()),
        Some(toml::Value::Array(items)) => Ok(items
            .iter()
            .map(|item| match item {
                toml::Value::Table(t) => Ok(t),
                other => Err(no_get(type_name(other))),
            })
            .collect()),
        Some(toml::Value::Table(t)) if t.is_empty() => Ok(Vec::new()),
        Some(toml::Value::String(s)) if s.is_empty() => Ok(Vec::new()),
        Some(toml::Value::Table(_) | toml::Value::String(_)) => Ok(vec![Err(no_get("str"))]),
        Some(other) => Err(format!("'{}' object is not iterable", type_name(other))),
    }
}

/// The Python type `tomllib` gives a TOML value, by its name in Python's messages.
pub fn type_name(v: &toml::Value) -> &'static str {
    match v {
        toml::Value::String(_) => "str",
        toml::Value::Integer(_) => "int",
        toml::Value::Float(_) => "float",
        toml::Value::Boolean(_) => "bool",
        toml::Value::Array(_) => "list",
        toml::Value::Table(_) => "dict",
        toml::Value::Datetime(d) => match (d.date, d.time) {
            (Some(_), Some(_)) => "datetime.datetime",
            (Some(_), None) => "datetime.date",
            _ => "datetime.time",
        },
    }
}

/// Python's `bool(v)`: empty strings, lists and tables, zero and false are false; dates
/// and times are true.
pub fn truthy(v: &toml::Value) -> bool {
    match v {
        toml::Value::String(s) => !s.is_empty(),
        toml::Value::Integer(i) => *i != 0,
        toml::Value::Float(f) => *f != 0.0,
        toml::Value::Boolean(b) => *b,
        toml::Value::Array(a) => !a.is_empty(),
        toml::Value::Table(t) => !t.is_empty(),
        toml::Value::Datetime(_) => true,
    }
}

/// A number as Python compares it: bools are 0 and 1.
enum Num {
    Int(i64),
    Float(f64),
}

fn num(v: &toml::Value) -> Option<Num> {
    match v {
        toml::Value::Integer(i) => Some(Num::Int(*i)),
        toml::Value::Boolean(b) => Some(Num::Int(*b as i64)),
        toml::Value::Float(f) => Some(Num::Float(*f)),
        _ => None,
    }
}

/// Python's `a == b` for the values `tomllib` makes (None for a missing id).
pub fn py_eq_opt(a: Option<&toml::Value>, b: Option<&toml::Value>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => py_eq(a, b),
        _ => false,
    }
}

pub fn py_eq(a: &toml::Value, b: &toml::Value) -> bool {
    use toml::Value as V;
    if let (Some(x), Some(y)) = (num(a), num(b)) {
        return match (x, y) {
            (Num::Int(x), Num::Int(y)) => x == y,
            (Num::Float(x), Num::Float(y)) => x == y,
            (Num::Int(i), Num::Float(f)) | (Num::Float(f), Num::Int(i)) => {
                f.fract() == 0.0 && f.abs() < 1e19 && f as i128 == i as i128
            }
        };
    }
    match (a, b) {
        (V::String(x), V::String(y)) => x == y,
        (V::Array(x), V::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(x, y)| py_eq(x, y))
        }
        (V::Table(x), V::Table(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| y.get(k).is_some_and(|w| py_eq(v, w)))
        }
        (V::Datetime(x), V::Datetime(y)) => datetime_eq(x, y),
        _ => false,
    }
}

/// Python's equality of the `datetime`, `date` and `time` objects `tomllib` makes: a
/// date is never equal to a datetime, a naive datetime never to an aware one, and aware
/// ones are equal when they name the same instant.
fn datetime_eq(x: &toml::value::Datetime, y: &toml::value::Datetime) -> bool {
    let micros = |t: &toml::value::Time| {
        ((t.hour as i64 * 60 + t.minute as i64) * 60 + t.second as i64) * 1_000_000
            + (t.nanosecond / 1000) as i64
    };
    let offset = |o: &Option<toml::value::Offset>| match o {
        None => None,
        Some(toml::value::Offset::Z) => Some(0i64),
        Some(toml::value::Offset::Custom { minutes }) => Some(*minutes as i64),
    };
    let days = |d: &toml::value::Date| days_from_civil(d.year as i64, d.month as i64, d.day as i64);
    match ((x.date, x.time), (y.date, y.time)) {
        ((Some(xd), Some(xt)), (Some(yd), Some(yt))) => {
            match (offset(&x.offset), offset(&y.offset)) {
                (None, None) => xd == yd && micros(&xt) == micros(&yt),
                (Some(xo), Some(yo)) => {
                    let at = |d, t, o: i64| days(d) * 86_400_000_000 + micros(t) - o * 60_000_000;
                    at(&xd, &xt, xo) == at(&yd, &yt, yo)
                }
                _ => false,
            }
        }
        ((Some(xd), None), (Some(yd), None)) => xd == yd,
        ((None, Some(xt)), (None, Some(yt))) => micros(&xt) == micros(&yt),
        _ => false,
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The order duplicate ids are listed in: None, numbers, strings (by code point), dates
/// and times, each group by value.
pub fn sort_key(v: Option<&toml::Value>) -> (u8, String, i128, String) {
    match v {
        None => (0, String::new(), 0, String::new()),
        Some(v) => match num(v) {
            Some(Num::Int(i)) => (1, String::new(), i as i128 * 1_000_000, String::new()),
            Some(Num::Float(f)) => (1, String::new(), (f * 1e6) as i128, repr(v)),
            None => match v {
                toml::Value::String(s) => (2, s.clone(), 0, String::new()),
                _ => (3, String::new(), 0, repr(v)),
            },
        },
    }
}

pub fn repr_opt(v: Option<&toml::Value>) -> String {
    v.map_or_else(|| "None".to_string(), repr)
}

/// Python's `repr()` of a value `tomllib` makes.
pub fn repr(v: &toml::Value) -> String {
    match v {
        toml::Value::String(s) => py::repr(s),
        toml::Value::Integer(i) => i.to_string(),
        toml::Value::Float(f) => float_repr(*f),
        toml::Value::Boolean(b) => if *b { "True" } else { "False" }.to_string(),
        toml::Value::Array(items) => {
            let items: Vec<String> = items.iter().map(repr).collect();
            format!("[{}]", items.join(", "))
        }
        toml::Value::Table(t) => {
            let items: Vec<String> = t
                .iter()
                .map(|(k, v)| format!("{}: {}", py::repr(k), repr(v)))
                .collect();
            format!("{{{}}}", items.join(", "))
        }
        toml::Value::Datetime(d) => datetime_repr(d),
    }
}

/// Python's `repr(float)`: the shortest digits that read back the same, in positional
/// form from 1e-4 up to 1e16 (with `.0` for a whole number), otherwise as `1e+16`.
fn float_repr(f: f64) -> String {
    if f.is_nan() {
        return "nan".to_string();
    }
    if f.is_infinite() {
        return if f > 0.0 { "inf" } else { "-inf" }.to_string();
    }
    let sci = format!("{f:e}");
    let (mantissa, exp) = sci.split_once('e').expect("{:e} has an exponent");
    let exp: i32 = exp.parse().expect("an exponent");
    let (sign, mantissa) = match mantissa.strip_prefix('-') {
        Some(m) => ("-", m),
        None => ("", mantissa),
    };
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    if !(-5 < exp && exp < 16) {
        let mut m = digits[..1].to_string();
        if digits.len() > 1 {
            m = format!("{m}.{}", &digits[1..]);
        }
        let e_sign = if exp < 0 { '-' } else { '+' };
        return format!("{sign}{m}e{e_sign}{:02}", exp.abs());
    }
    let point = exp + 1;
    let body = if point <= 0 {
        format!("0.{}{digits}", "0".repeat((-point) as usize))
    } else if point as usize >= digits.len() {
        format!("{digits}{}.0", "0".repeat(point as usize - digits.len()))
    } else {
        format!(
            "{}.{}",
            &digits[..point as usize],
            &digits[point as usize..]
        )
    };
    format!("{sign}{body}")
}

/// Python's `repr()` of the `datetime`, `date` or `time` `tomllib` makes (microseconds:
/// tomllib keeps 6 digits of a fraction).
fn datetime_repr(d: &toml::value::Datetime) -> String {
    let time_fields = |t: &toml::value::Time| {
        let mut f = vec![
            t.hour as u32,
            t.minute as u32,
            t.second as u32,
            t.nanosecond / 1000,
        ];
        for _ in 0..2 {
            if f.last() == Some(&0) {
                f.pop();
            }
        }
        f.iter().map(u32::to_string).collect::<Vec<_>>()
    };
    let tz = |o: &toml::value::Offset| match o {
        toml::value::Offset::Z | toml::value::Offset::Custom { minutes: 0 } => {
            "datetime.timezone.utc".to_string()
        }
        toml::value::Offset::Custom { minutes } => {
            let secs = *minutes as i64 * 60;
            let (days, secs) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
            let delta = match (days, secs) {
                (0, s) => format!("seconds={s}"),
                (d, 0) => format!("days={d}"),
                (d, s) => format!("days={d}, seconds={s}"),
            };
            format!("datetime.timezone(datetime.timedelta({delta}))")
        }
    };
    match (d.date, d.time) {
        (Some(date), Some(time)) => {
            let mut f = vec![
                date.year.to_string(),
                date.month.to_string(),
                date.day.to_string(),
            ];
            let mut t = time_fields(&time);
            // A datetime drops a zero second and microsecond, never the minute.
            while t.len() < 2 {
                t.push("0".to_string());
            }
            f.extend(t);
            if let Some(o) = &d.offset {
                f.push(format!("tzinfo={}", tz(o)));
            }
            format!("datetime.datetime({})", f.join(", "))
        }
        (Some(date), None) => format!("datetime.date({}, {}, {})", date.year, date.month, date.day),
        (_, Some(time)) => {
            let mut t = time_fields(&time);
            while t.len() < 2 {
                t.push("0".to_string());
            }
            format!("datetime.time({})", t.join(", "))
        }
        (None, None) => "None".to_string(),
    }
}

/// Python's `UnicodeDecodeError` text for `raw`, which is not UTF-8.
/// The bad sequence is the start byte and the continuation bytes that fit it (Rust's
/// `error_len`, or what is left at the end): one byte is named by its value, more by their
/// positions (`bytes in position 1-2`).
pub fn utf8_error(raw: &[u8], e: &std::str::Utf8Error) -> String {
    let at = e.valid_up_to();
    let (len, reason) = match e.error_len() {
        None => (raw.len() - at, "unexpected end of data"),
        Some(n) if matches!(raw[at], 0x80..=0xc1 | 0xf5..=0xff) => (n, "invalid start byte"),
        Some(n) => (n, "invalid continuation byte"),
    };
    if len > 1 {
        format!(
            "'utf-8' codec can't decode bytes in position {at}-{}: {reason}",
            at + len - 1
        )
    } else {
        format!(
            "'utf-8' codec can't decode byte 0x{:02x} in position {at}: {reason}",
            raw[at]
        )
    }
}

/// A TOML parser error on one line, as `tomllib` words its own: the message, then where
/// (`(at line L, column C)`).
fn toml_error(text: &str, e: &toml::de::Error) -> String {
    let message = e
        .message()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("; ");
    match e.span() {
        Some(span) => {
            let before = &text[..span.start.min(text.len())];
            let line = before.matches('\n').count() + 1;
            let column = before
                .rsplit('\n')
                .next()
                .unwrap_or_default()
                .chars()
                .count()
                + 1;
            format!("{message} (at line {line}, column {column})")
        }
        None => message,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A document [`PARSER_DEPTH`] levels deep.
    fn deepest() -> String {
        let path = |k: &str, n: usize| vec![k; n].join(".");
        let headers: String = (1..=79)
            .map(|n| format!("[[{}]]\n", path("a", n)))
            .collect();
        let open = format!("{{{} = ", path("c", 79));
        format!(
            "{headers}{} = {}1{}\n",
            path("b", 79),
            open.repeat(79),
            "}".repeat(79)
        )
    }

    /// How deep `value` goes, itself counted.
    fn depth(value: &toml::Value) -> usize {
        let (mut most, mut todo) = (0, vec![(value, 1)]);
        while let Some((v, n)) = todo.pop() {
            match v {
                toml::Value::Array(a) => todo.extend(a.iter().map(|v| (v, n + 1))),
                toml::Value::Table(t) => todo.extend(t.values().map(|v| (v, n + 1))),
                _ => continue,
            }
            most = most.max(n);
        }
        most
    }

    /// The bound [`STACK`] rests on: the parser builds [`PARSER_DEPTH`] levels, refuses one
    /// more of each kind, and a quarter of the stack is enough to parse, convert and drop
    /// them. A new version of the crate that changes any of these fails here.
    #[test]
    fn the_deepest_document() {
        let text = deepest();
        let got = std::thread::Builder::new()
            .stack_size(STACK / 4)
            .spawn(move || {
                let doc = text.parse::<toml::Table>().expect("within every cap");
                depth(&toml::Value::Table(doc))
            })
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(got, PARSER_DEPTH);
        // Each cap by itself: 79 is taken, 80 is not.
        let key = |n: usize| vec!["a"; n].join(".");
        let forms: [&dyn Fn(usize) -> String; 6] = [
            &|n| format!("{} = 1", key(n)),
            &|n| format!("[{}]", key(n)),
            &|n| format!("[[{}]]", key(n)),
            &|n| format!("x = {{{} = 1}}", key(n)),
            &|n| format!("x = {}{}", "[".repeat(n), "]".repeat(n)),
            &|n| format!("x = {}1{}", "{a = ".repeat(n), "}".repeat(n)),
        ];
        for form in forms {
            assert!(loads(&form(79)).is_ok(), "{}", form(79));
            assert!(loads(&form(80)).is_err(), "{}", form(80));
        }
        // Arrays and inline tables share one count.
        let mixed = |n: usize| format!("x = {}{}", "[{a = [".repeat(n), "]}]".repeat(n));
        assert!(loads(&mixed(26)).is_ok() && loads(&mixed(27)).is_err());
    }

    /// [`MAX_DEPTH`] itself is taken, one more is not.
    #[test]
    fn depth_limit() {
        let nested = |n: usize| {
            let keys = vec!["k"; n - 60].join(".");
            format!("{keys} = {}{}", "[".repeat(60), "]".repeat(60))
        };
        let doc = loads(&nested(MAX_DEPTH)).unwrap();
        assert_eq!(depth(&toml::Value::Table(doc)), MAX_DEPTH);
        assert_eq!(
            loads(&nested(MAX_DEPTH + 1)),
            Err(LoadError::Invalid(
                "nested deeper than 100 levels".to_string()
            ))
        );
    }

    #[test]
    fn private_key_however_written() {
        for bad in [
            "$__toml_private_datetime",
            "\\u0024__toml_private_datetime",
            "\\\\u0024__toml_private_date\\U00000074ime",
        ] {
            assert!(names_private_key(bad), "{bad}");
        }
        for fine in [
            "",
            "\\",
            "\\u",
            "\\u00",
            "\\u00é9",
            "\\Uffffffff",
            "$__toml_private",
            "\\\\d+\\.x",
        ] {
            assert!(!names_private_key(fine), "{fine}");
        }
    }

    #[test]
    fn float_repr_like_python() {
        let cases = [
            (1.0, "1.0"),
            (2.5, "2.5"),
            (-0.0, "-0.0"),
            (0.1, "0.1"),
            (1e16, "1e+16"),
            (1e15, "1000000000000000.0"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (1.5e300, "1.5e+300"),
            (123456.789, "123456.789"),
            (f64::INFINITY, "inf"),
        ];
        for (f, want) in cases {
            assert_eq!(float_repr(f), want, "{f}");
        }
    }

    #[test]
    fn datetime_repr_like_python() {
        let parse = |s: &str| -> toml::value::Datetime { s.parse().unwrap() };
        assert_eq!(
            datetime_repr(&parse("2020-01-02T03:04:00")),
            "datetime.datetime(2020, 1, 2, 3, 4)"
        );
        assert_eq!(
            datetime_repr(&parse("2020-01-02T03:04:05.5Z")),
            "datetime.datetime(2020, 1, 2, 3, 4, 5, 500000, tzinfo=datetime.timezone.utc)"
        );
        assert_eq!(
            datetime_repr(&parse("2020-01-02T00:00:00-01:00")),
            "datetime.datetime(2020, 1, 2, 0, 0, tzinfo=datetime.timezone(datetime.timedelta(days=-1, seconds=82800)))"
        );
        assert_eq!(
            datetime_repr(&parse("2020-01-02")),
            "datetime.date(2020, 1, 2)"
        );
        assert_eq!(datetime_repr(&parse("07:32:00")), "datetime.time(7, 32)");
        assert!(datetime_eq(
            &parse("2020-01-02T01:00:00+01:00"),
            &parse("2020-01-02T00:00:00Z")
        ));
        assert!(!datetime_eq(
            &parse("2020-01-02T00:00:00"),
            &parse("2020-01-02T00:00:00Z")
        ));
    }

    #[test]
    fn utf8_errors_as_python_words_them() {
        let msg = |raw: &[u8]| utf8_error(raw, &std::str::from_utf8(raw).unwrap_err());
        assert_eq!(
            msg(b"ab\xff"),
            "'utf-8' codec can't decode byte 0xff in position 2: invalid start byte"
        );
        assert_eq!(
            msg(b"\xe2\x28\xa1"),
            "'utf-8' codec can't decode byte 0xe2 in position 0: invalid continuation byte"
        );
        assert_eq!(
            msg(b"a\xe2\x82"),
            "'utf-8' codec can't decode bytes in position 1-2: unexpected end of data"
        );
        assert_eq!(
            msg(b"\xe2\x82("),
            "'utf-8' codec can't decode bytes in position 0-1: invalid continuation byte"
        );
        assert_eq!(
            msg(b"\xf0\x9f\x98x"),
            "'utf-8' codec can't decode bytes in position 0-2: invalid continuation byte"
        );
        assert_eq!(
            msg(b"ab\xe2"),
            "'utf-8' codec can't decode byte 0xe2 in position 2: unexpected end of data"
        );
        assert_eq!(
            msg(b"\xed\xa0\x80"),
            "'utf-8' codec can't decode byte 0xed in position 0: invalid continuation byte"
        );
    }
}
