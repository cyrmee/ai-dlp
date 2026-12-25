//! OCR: the text inside the images and PDFs of an inspected request, for the engine's
//! `media_text` and `ocr_notes` (0.6.0's `OCR` class, `_limit_resources` and `ocr_media`,
//! core/ai_dlp.py:1343-1467 and :2838-2867). The engine finds the images and PDFs
//! (`Engine::media_of`; for a body it declines, [`crate::lastresort::media_blobs`]), this
//! module reads them with the tools 0.6.0 runs, with the same arguments, and the scan then
//! removes one that holds a secret. It runs on the runtime, between two admissions of the
//! request under `scan-memory` (crate::scan), never holding one.
//!
//! - **Tools.** tesseract for images and for PDF pages without a text layer or with an
//!   image; poppler's pdftotext, pdfimages, pdfinfo and pdftoppm for PDFs. Each is found on
//!   PATH when the proxy starts ([`crate::config::OcrTools`], `shutil.which` in 0.6.0),
//!   never named by a request. Without tesseract there is no OCR at all (the readable-text
//!   scan only, no note, as 0.6.0); without poppler a PDF is noted as unread.
//! - **Limits** (`OCR_*` from core/rules): `OCR_MAX_BYTES` per file, `OCR_MAX_PIXELS` per
//!   image and rendered page, `OCR_MAX_PAGES` pages OCR'd per PDF, `OCR_MAX_PDF_IMAGES`
//!   embedded images per PDF, `OCR_DPI`, `OCR_MAX_ITEMS` new files per request,
//!   `OCR_TIMEOUT` per tool run (the tool is killed), `OCR_REQUEST_DEADLINE` for all of a
//!   request's OCR (the tool running then is killed), and in each tool `RLIMIT_AS` =
//!   `OCR_MEMORY` and `RLIMIT_FSIZE` = `OCR_FILE_SIZE`, set between fork and exec.
//! - **Never refused.** A limit or a tool failure is a note in the request's event, and the
//!   file goes on with the readable-text scan only: 0.6.0's rule ("Limits and tool failures
//!   are noted, never refused").
//! - **Bounded here too** (0.6.0 has none of these), ruling R-3.13:
//!   - at most [`concurrency`] tool runs at once in the whole proxy;
//!   - the OCR text of one request at most `text_limit` bytes (the decoding limit of
//!     `scan-memory`, the most a decoded body may take): pdftotext's output is read up to
//!     what is left of it, a file whose text would pass it is noted as unread;
//!   - tesseract's output, and the listings, at most [`TOOL_OUTPUT`] bytes (8 MiB); a tool
//!     writing more is killed and the file noted;
//!   - a tool's error output kept up to [`STDERR_KEPT`] bytes (the rest read and dropped);
//!   - the cache at `OCR_CACHE` entries and [`CACHE_BYTES`] bytes of text.
//!
//!   Images on disk (pages rendered, images extracted from a PDF) are given to tesseract as
//!   files, never read back into memory.
//! - **Cache.** The text of each file by its sha256 digest, least recently used first out,
//!   so the history an agent sends again every turn is not read again.

use crate::config::OcrTools;
use crate::log;
use crate::lru::Ordered;
use crate::pytext::{py_splitlines_str, py_strip};
use aidlp_scan::extract::Notes;
use aidlp_scan::pypatterns as pp;
use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;

/// Bytes of a tool's error output kept for its note (the note shows 160 characters).
pub(crate) const STDERR_KEPT: usize = 64 << 10;
/// The most bytes tesseract (and pdfimages' and pdfinfo's listings) may write to its
/// standard output: the text of one image.
pub(crate) const TOOL_OUTPUT: usize = 8 << 20;
/// Bytes of OCR text the cache holds at most, besides `OCR_CACHE` entries: a text larger
/// than this is not cached.
pub(crate) const CACHE_BYTES: usize = 64 << 20;
/// A tool waiting this long for a free run, or running this long, is logged.
const SLOW: Duration = Duration::from_secs(5);

/// OCR text, shared with the cache: a cache hit costs no copy.
pub(crate) type Text = Arc<Vec<u8>>;

/// OCR text by the sha256 digest of each file, in the order read (`Job::media_text`).
pub(crate) type MediaText = Vec<(Vec<u8>, Text)>;

/// What a request's OCR gives: the text of its files, and the notes written on the way.
#[derive(Clone, Debug, Default)]
pub(crate) struct Read {
    pub media_text: MediaText,
    pub notes: Vec<Vec<u8>>,
}

impl Read {
    /// Nothing read: the request's OCR stopped at its deadline before any tool ran.
    pub(crate) fn stopped(deadline: Duration) -> Read {
        let mut notes = Notes::new();
        notes.add(stopped_note(deadline).as_bytes());
        Read {
            media_text: Vec::new(),
            notes: notes.into_items(),
        }
    }

    /// Bytes of OCR text (keys and texts), as the engine admits them.
    pub(crate) fn len(&self) -> usize {
        self.media_text.iter().map(|(k, t)| k.len() + t.len()).sum()
    }
}

/// Tool runs at once in the whole proxy: half the CPUs the process may use, at least 1 and
/// at most 4. tesseract runs several threads of its own (OpenMP), and each run may take
/// `OCR_MEMORY` (2 GiB) of address space, so 8 GiB at most for all of them.
pub(crate) fn concurrency() -> usize {
    std::thread::available_parallelism()
        .map_or(1, |n| n.get() / 2)
        .clamp(1, 4)
}

pub(crate) struct Ocr {
    tools: OcrTools,
    /// `OCR_TIMEOUT`, per tool run.
    timeout: Duration,
    /// `OCR_REQUEST_DEADLINE`, for all of a request's OCR.
    deadline: Duration,
    runs: Semaphore,
    cache: Mutex<Cache>,
    /// Where the PDF folders are made (the system's temporary folder).
    tmp: PathBuf,
}

#[derive(Default)]
struct Cache {
    texts: Ordered<[u8; 32], Text>,
    bytes: usize,
}

/// Why a file goes without OCR: 0.6.0's `ScanError` message.
type Unread = String;

/// What a file read now may still add to the request's OCR text, and the request's limit
/// (for the note).
#[derive(Clone, Copy)]
struct Room {
    left: usize,
    limit: usize,
}

impl Room {
    /// The note for a file whose text would pass the request's limit.
    fn passed(&self) -> Unread {
        format!(
            "the request's OCR text passed {} MiB (the decoding limit)",
            self.limit >> 20
        )
    }

    fn less(self, used: usize) -> Room {
        Room {
            left: self.left.saturating_sub(used),
            ..self
        }
    }
}

/// How much of a tool's standard output is read, and the note when it writes more.
struct Cap {
    bytes: usize,
    /// None: "<tool> could not read an image or PDF: output larger than <bytes> bytes".
    over: Option<Unread>,
}

impl Cap {
    /// At most `tool` bytes, and no more than the room left.
    fn of(tool: usize, room: Room) -> Cap {
        match room.left < tool {
            true => Cap {
                bytes: room.left,
                over: Some(room.passed()),
            },
            false => Cap {
                bytes: tool,
                over: None,
            },
        }
    }
}

/// What a tool reads on its standard input.
enum Input<'a> {
    Nothing,
    Bytes(&'a [u8]),
    File(&'a Path),
}

/// An image for tesseract: in memory (from the request), or a file (from a PDF).
#[derive(Clone, Copy)]
enum Image<'a> {
    Bytes(&'a [u8]),
    File(&'a Path),
}

impl Ocr {
    /// OCR with 0.6.0's limits, with the tools found.
    pub(crate) fn new(tools: OcrTools) -> Ocr {
        Ocr::with_limits(
            tools,
            Duration::from_secs(pp::OCR_TIMEOUT as u64),
            Duration::from_secs(pp::OCR_REQUEST_DEADLINE as u64),
        )
    }

    /// OCR with a tool timeout and a request deadline of its own (tests).
    pub(crate) fn with_limits(tools: OcrTools, timeout: Duration, deadline: Duration) -> Ocr {
        Ocr {
            tools,
            timeout,
            deadline,
            runs: Semaphore::new(concurrency()),
            cache: Mutex::new(Cache::default()),
            tmp: std::env::temp_dir(),
        }
    }

    /// The same, its PDF folders made in `tmp` (tests).
    #[cfg(test)]
    pub(crate) fn in_folder(mut self, tmp: PathBuf) -> Ocr {
        self.tmp = tmp;
        self
    }

    /// `OCR.available`: tesseract is installed.
    pub(crate) fn available(&self) -> bool {
        self.tools.tesseract.is_some()
    }

    /// `OCR_REQUEST_DEADLINE`.
    pub(crate) fn deadline(&self) -> Duration {
        self.deadline
    }

    /// `ocr_media`: the text of each image and PDF (`media`, as the engine found them) by
    /// its digest, and the notes written on the way. Files already read come first, then at
    /// most `OCR_MAX_ITEMS` new ones, all within `deadline` (`OCR_REQUEST_DEADLINE`, or
    /// less when the request's own deadline is nearer), and at most `text_limit` bytes of
    /// text in all.
    pub(crate) async fn media(
        &self,
        media: &[Vec<u8>],
        text_limit: usize,
        deadline: Duration,
    ) -> Read {
        let mut notes = Notes::new();
        let mut texts: MediaText = Vec::new();
        if self.available() && !media.is_empty() {
            let (todo, mut new): (Vec<&Vec<u8>>, Vec<&Vec<u8>>) =
                media.iter().partition(|raw| self.cached(raw));
            let max = pp::OCR_MAX_ITEMS as usize;
            if new.len() > max {
                notes.add(
                    format!(
                        "{} images/PDFs sent without OCR (limit {max} per request)",
                        new.len() - max
                    )
                    .as_bytes(),
                );
                new.truncate(max);
            }
            let room = Room {
                left: text_limit,
                limit: text_limit,
            };
            let mut used = 0usize;
            let read_all = async {
                for raw in todo.iter().chain(new.iter()) {
                    let key = aidlp_scan::redact::digest(raw).to_vec();
                    if texts.iter().any(|(k, _)| *k == key) {
                        continue; // the same file again: read once
                    }
                    match self.text_of(raw, room.less(used)).await {
                        Err(why) => {
                            notes.add(format!("image/PDF sent without OCR: {why}").as_bytes())
                        }
                        Ok(text) if !text.is_empty() => {
                            used += text.len();
                            texts.push((key, text));
                        }
                        Ok(_) => {}
                    }
                }
            };
            let ended = tokio::time::timeout(deadline, read_all).await;
            if ended.is_err() {
                log::line(format_args!(
                    "ai-dlp: OCR stopped at the request deadline ({} s)",
                    deadline.as_secs()
                ));
                notes.add(stopped_note(deadline).as_bytes());
            }
        }
        Read {
            media_text: texts,
            notes: notes.into_items(),
        }
    }

    /// `media` with a 64 MiB text limit and the OCR deadline (tests).
    #[cfg(test)]
    pub(crate) async fn media_all(&self, media: &[Vec<u8>]) -> (MediaText, Vec<Vec<u8>>) {
        let read = self.media(media, 64 << 20, self.deadline).await;
        (read.media_text, read.notes)
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The text cached for the file of this digest, if any.
    pub(crate) fn cached_text(&self, digest: &[u8; 32]) -> Option<Text> {
        self.cache().texts.get(digest).cloned()
    }

    /// `OCR.cached`.
    fn cached(&self, raw: &[u8]) -> bool {
        let key = aidlp_scan::redact::digest(raw);
        self.cache().texts.get(&key).is_some()
    }

    /// `OCR.text_of`: from the cache (moved to its end), or read and cached; at most
    /// `room` bytes of it.
    async fn text_of(&self, raw: &[u8], room: Room) -> Result<Text, Unread> {
        let key = aidlp_scan::redact::digest(raw);
        {
            let mut cache = self.cache();
            if let Some(text) = cache.texts.remove(&key) {
                cache.texts.set_last(key, text.clone());
                return match text.len() > room.left {
                    true => Err(room.passed()),
                    false => Ok(text),
                };
            }
        }
        if raw.len() > pp::OCR_MAX_BYTES as usize {
            return Err(format!(
                "image or PDF of {} MB is too large to check for secrets",
                raw.len() / 1_000_000
            ));
        }
        let text = Arc::new(
            match raw.starts_with(b"%PDF-") {
                true => self.pdf(raw, room).await?,
                false => self.image(Image::Bytes(raw), room, None).await?,
            }
            .into_bytes(),
        );
        let mut cache = self.cache();
        let cache = &mut *cache;
        if let Some(old) = cache.texts.remove(&key) {
            cache.bytes -= old.len();
        }
        cache.bytes += text.len();
        cache.texts.set_last(key, text.clone());
        while cache.texts.len() > pp::OCR_CACHE as usize || cache.bytes > CACHE_BYTES {
            match cache.texts.pop_first() {
                Some((_, old)) => cache.bytes -= old.len(),
                None => break,
            }
        }
        Ok(text)
    }

    /// `OCR._image`: tesseract over the image, unless its header says it is too large.
    async fn image(
        &self,
        image: Image<'_>,
        room: Room,
        keep: Option<&Arc<TempDir>>,
    ) -> Result<String, Unread> {
        // A file here is always a PNG (pdftoppm -png, pdfimages -png): its size is in the
        // first 24 bytes.
        let mut head = [0u8; 64];
        let (header, input): (&[u8], Input) = match image {
            Image::Bytes(raw) => (raw, Input::Bytes(raw)),
            Image::File(path) => {
                use std::io::Read as _;
                let n = std::fs::File::open(path)
                    .and_then(|mut f| f.read(&mut head))
                    .map_err(|e| format!("tesseract could not read an image or PDF: {e}"))?;
                (&head[..n], Input::File(path))
            }
        };
        if let Some((w, h)) = image_size(header)
            && u128::from(w) * u128::from(h) > pp::OCR_MAX_PIXELS as u128
        {
            return Err(format!(
                "image of {w}x{h} pixels is too large to check for secrets"
            ));
        }
        let tesseract = self.tools.tesseract.as_deref().ok_or_else(no_tesseract)?;
        let args: [&OsStr; 4] = ["stdin", "stdout", "-l", "eng"].map(OsStr::new);
        let out = self
            .run(tesseract, &args, input, Cap::of(TOOL_OUTPUT, room), keep)
            .await?;
        Ok(text(out))
    }

    /// `OCR._pdf`: the text layer, then tesseract over every page without text or with an
    /// image (rendered at `OCR_DPI`) and over every embedded image at its own resolution.
    async fn pdf(&self, raw: &[u8], room: Room) -> Result<String, Unread> {
        let t = &self.tools;
        let (Some(pdftotext), Some(pdftoppm), Some(pdfimages), Some(pdfinfo)) = (
            t.pdftotext.as_deref(),
            t.pdftoppm.as_deref(),
            t.pdfimages.as_deref(),
            t.pdfinfo.as_deref(),
        ) else {
            return Err(
                "PDF text cannot be checked: poppler (pdftotext, pdftoppm, pdfimages, \
                        pdfinfo) is not installed"
                    .into(),
            );
        };
        let tmp = Arc::new(
            TempDir::new(&self.tmp).map_err(|e| format!("PDF text cannot be checked: {e}"))?,
        );
        let keep = Some(&tmp);
        let src = tmp.0.join("in.pdf");
        std::fs::write(&src, raw).map_err(|e| format!("PDF text cannot be checked: {e}"))?;
        let s = src.as_os_str();
        let o = OsStr::new;
        let listing_cap = || Cap {
            bytes: TOOL_OUTPUT,
            over: None,
        };
        // The text layer: as much as the request's OCR text may still take.
        let layer = self
            .run(
                pdftotext,
                &[o("-layout"), s, o("-")],
                Input::Nothing,
                Cap::of(usize::MAX, room),
                keep,
            )
            .await?;
        let mut out = text(layer);
        // OCR every page without a text layer (scans) AND every page that embeds an image
        // (a screenshot inside a text document), whatever its text layer says.
        let listing = text(
            self.run(
                pdfimages,
                &[o("-list"), s],
                Input::Nothing,
                listing_cap(),
                keep,
            )
            .await?,
        );
        let embedded = image_listing(&listing);
        // Refused before anything is extracted: too many images, or any image too large.
        let max_images = pp::OCR_MAX_PDF_IMAGES as usize;
        if embedded.len() > max_images {
            return Err(format!(
                "PDF embeds {} images; at most {max_images} are checked",
                embedded.len()
            ));
        }
        for &(page, w, h) in &embedded {
            if w.saturating_mul(h) > pp::OCR_MAX_PIXELS as u128 {
                return Err(format!(
                    "PDF page {page} embeds a {w}x{h} image, too large to check for secrets"
                ));
            }
        }
        let mut need: BTreeSet<u128> = {
            let mut pages: Vec<&str> = out.split('\x0c').collect();
            if pages.last().is_some_and(|p| py_strip(p).is_empty()) {
                pages.pop();
            }
            pages
                .iter()
                .enumerate()
                .filter(|(_, page)| py_strip(page).chars().count() < 20)
                .map(|(n, _)| n as u128 + 1)
                .collect()
        };
        need.extend(embedded.iter().map(|&(page, _, _)| page));
        if need.len() > pp::OCR_MAX_PAGES as usize {
            return Err(format!(
                "PDF has {} pages with images or without text; OCR is limited to {}",
                need.len(),
                pp::OCR_MAX_PAGES
            ));
        }
        let mut sizes = HashMap::new();
        if let Some(last) = need.last() {
            let last = last.to_string();
            let info = self
                .run(
                    pdfinfo,
                    &[o("-box"), o("-f"), o("1"), o("-l"), o(&last), s],
                    Input::Nothing,
                    listing_cap(),
                    keep,
                )
                .await?;
            sizes = page_sizes(&text(info));
        }
        for &n in &need {
            // Rendered at a fixed resolution (never shrunk, which could make small text
            // unreadable); a page too large at that resolution is refused instead.
            let (w, h) = sizes.get(&n).copied().unwrap_or((0.0, 0.0));
            let dpi = pp::OCR_DPI as f64;
            let (wpx, hpx) = ((w / 72.0 * dpi).ceil(), (h / 72.0 * dpi).ceil());
            if wpx == 0.0 || hpx == 0.0 || wpx * hpx > pp::OCR_MAX_PIXELS as f64 {
                return Err(format!(
                    "PDF page {n} is too large to check for secrets at {} dpi",
                    pp::OCR_DPI
                ));
            }
            let page = tmp.0.join(format!("p{n}"));
            // The full page (MediaBox), so content outside the CropBox is read too; -W/-H
            // cap the output at the size just checked (the larger box). Both are whole,
            // positive and at most OCR_MAX_PIXELS here, so `as u64` is exact.
            let (n, dpi, wpx, hpx) = (
                n.to_string(),
                pp::OCR_DPI.to_string(),
                (wpx as u64).to_string(),
                (hpx as u64).to_string(),
            );
            let args = [
                o("-f"),
                o(&n),
                o("-l"),
                o(&n),
                o("-r"),
                o(&dpi),
                o("-x"),
                o("0"),
                o("-y"),
                o("0"),
                o("-W"),
                o(&wpx),
                o("-H"),
                o(&hpx),
                o("-png"),
                o("-singlefile"),
                s,
                page.as_os_str(),
            ];
            self.run(pdftoppm, &args, Input::Nothing, listing_cap(), keep)
                .await?;
            let png = page.with_extension("png");
            let read = self
                .image(Image::File(&png), room.less(out.len() + 1), keep)
                .await?;
            out.push('\n');
            out.push_str(&read);
        }
        // Embedded images at their native resolution too, so a high-resolution screenshot
        // is read in full detail rather than as it appears on the page.
        let images = tmp.0.join("images");
        std::fs::create_dir(&images).map_err(|e| format!("PDF text cannot be checked: {e}"))?;
        let prefix = images.join("img");
        self.run(
            pdfimages,
            &[o("-png"), s, prefix.as_os_str()],
            Input::Nothing,
            listing_cap(),
            keep,
        )
        .await?;
        let mut extracted: Vec<PathBuf> = std::fs::read_dir(&images)
            .map_err(|e| format!("pdfimages could not read an image or PDF: {e}"))?
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .collect();
        extracted.sort();
        if extracted.len() > max_images {
            return Err(format!(
                "PDF embeds {} images; at most {max_images} are checked",
                extracted.len()
            ));
        }
        for f in extracted {
            let suffix = f
                .extension()
                .map(|e| format!(".{}", e.to_string_lossy()))
                .unwrap_or_default();
            if suffix != ".png" {
                // Formats pdfimages could not convert (JBIG2/CCITT as .pbm, say).
                return Err(format!(
                    "PDF embeds an image ({suffix}) that cannot be checked for secrets"
                ));
            }
            let read = self
                .image(Image::File(&f), room.less(out.len() + 1), keep)
                .await?;
            out.push('\n');
            out.push_str(&read);
        }
        Ok(out)
    }

    /// `OCR._run`: the tool with `args`, `input` on its standard input, its standard output
    /// returned (at most `cap` bytes). It runs under the OCR limits ([`limit_resources`])
    /// and is killed at the timeout, when its output passes the cap, and when the request's
    /// OCR is dropped (the deadline), and then waited for, so it writes nothing more.
    async fn run(
        &self,
        program: &Path,
        args: &[&OsStr],
        input: Input<'_>,
        cap: Cap,
        keep: Option<&Arc<TempDir>>,
    ) -> Result<Vec<u8>, Unread> {
        let name = program
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let failed =
            |why: &dyn std::fmt::Display| format!("{name} could not read an image or PDF: {why}");
        let asked = Instant::now();
        let _run = self.runs.acquire().await.map_err(|e| failed(&e))?;
        let waited = asked.elapsed();
        let mut cmd = tokio::process::Command::new(program);
        let (stdin, data) = match input {
            Input::Nothing => (Stdio::null(), None),
            Input::Bytes(data) => (Stdio::piped(), Some(data)),
            Input::File(path) => (
                Stdio::from(std::fs::File::open(path).map_err(|e| failed(&e))?),
                None,
            ),
        };
        cmd.args(args)
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        crate::sys::limit_before(&mut cmd);
        let began = Instant::now();
        let child = cmd.spawn().map_err(|e| failed(&e))?;
        // One that cannot be limited is not run (it is killed as it is dropped).
        let _limited = crate::sys::limit_running(&child).map_err(|e| failed(&e))?;
        let mut tool = Running {
            child: Some(child),
            settled: false,
            keep: keep.cloned(),
            name: &name,
            waited,
            began,
        };
        let (child, settled) = (
            tool.child.as_mut().expect("just spawned"),
            &mut tool.settled,
        );
        let (stdin, stdout, stderr) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take());
        let limit = cap.bytes;
        let ran = tokio::time::timeout(self.timeout, async {
            let write = async move {
                if let (Some(mut stdin), Some(data)) = (stdin, data) {
                    // A tool that stops reading early is not an error (communicate()).
                    let _ = stdin.write_all(data).await;
                }
                Ok::<(), Overflow>(())
            };
            let (_, out, err) = tokio::try_join!(write, read_capped(stdout, limit), async {
                Ok::<Vec<u8>, Overflow>(read_kept(stderr, STDERR_KEPT).await)
            })?;
            let status = child.wait().await;
            // Waited for, whatever it gave: nothing left to stop (crate::ocr::Running).
            *settled = true;
            Ok::<_, Overflow>((out, err, status))
        })
        .await;
        let ran_for = began.elapsed();
        if waited >= SLOW || ran_for >= SLOW || !matches!(ran, Ok(Ok(_))) {
            log::line(format_args!(
                "ai-dlp: OCR: {name} waited {:.1} s for a free run (at most {} at once), \
                 then ran {:.1} s{}",
                waited.as_secs_f64(),
                concurrency(),
                ran_for.as_secs_f64(),
                match &ran {
                    Ok(Ok(_)) => "",
                    Ok(Err(Overflow)) => ": output past its limit, stopped",
                    Err(_) => ": timed out, stopped",
                }
            ));
        }
        match ran {
            Ok(Ok((out, err, Ok(status)))) => match status.success() {
                true => Ok(out),
                false => {
                    let err = String::from_utf8_lossy(&err);
                    let err: String = py_strip(&err).chars().take(160).collect();
                    Err(failed(&err))
                }
            },
            Ok(Ok((_, _, Err(e)))) => Err(failed(&e)),
            Ok(Err(Overflow)) => {
                tool.stop().await;
                Err(cap
                    .over
                    .unwrap_or_else(|| failed(&format!("output larger than {limit} bytes"))))
            }
            Err(_) => {
                tool.stop().await;
                Err(format!("{name} timed out reading an image or PDF"))
            }
        }
    }
}

/// `ocr_media`'s note at the request deadline.
fn stopped_note(deadline: Duration) -> String {
    format!(
        "OCR stopped after {} s; remaining images/PDFs sent without OCR",
        deadline.as_secs()
    )
}

fn no_tesseract() -> Unread {
    "tesseract is not installed".into()
}

/// A tool's output as text: as it is when it is UTF-8 (no copy), else with U+FFFD for
/// what is not (`decode("utf-8", "replace")`).
fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// A tool wrote more than its output limit.
struct Overflow;

/// A running tool. Dropped before it was waited for (the request's OCR dropped at its
/// deadline), it is killed, and reaped by a task of its own on the runtime, which keeps
/// the PDF's folder (`keep`) until then: the folder is removed only once the tool can
/// write nothing more in it. Nothing in the drop blocks.
struct Running<'a> {
    child: Option<tokio::process::Child>,
    /// `wait` returned (Ok or Err): nothing to stop.
    settled: bool,
    keep: Option<Arc<TempDir>>,
    name: &'a str,
    waited: Duration,
    began: Instant,
}

impl Running<'_> {
    /// `_kill` and `proc.wait()`: a tool that has just ended is not an error.
    async fn stop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.start_kill();
            let _ = child.wait().await;
        }
        self.settled = true;
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        let Some(mut child) = self.child.take() else {
            return;
        };
        // None once tokio has reaped it: nothing to do.
        if child.id().is_none() {
            return;
        }
        log::line(format_args!(
            "ai-dlp: OCR: {} waited {:.1} s for a free run, then ran {:.1} s: stopped at the \
             request deadline",
            self.name,
            self.waited.as_secs_f64(),
            self.began.elapsed().as_secs_f64()
        ));
        let _ = child.start_kill();
        let keep = self.keep.take();
        let reap = async move {
            let _ = child.wait().await;
            drop(keep); // the folder goes once the tool is gone
        };
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn(reap);
            }
            // Outside a runtime (never in the proxy): a thread of its own waits.
            Err(_) => {
                std::thread::spawn(move || {
                    if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        rt.block_on(reap);
                    }
                });
            }
        }
    }
}

/// All of `pipe`, or `Overflow` once it passes `limit` bytes.
async fn read_capped(
    pipe: Option<impl AsyncRead + Unpin>,
    limit: usize,
) -> Result<Vec<u8>, Overflow> {
    let mut out = Vec::new();
    let Some(mut pipe) = pipe else {
        return Ok(out);
    };
    let mut buf = vec![0u8; 64 << 10];
    loop {
        match pipe.read(&mut buf).await {
            Ok(0) | Err(_) => return Ok(out),
            Ok(n) if out.len() + n > limit => return Err(Overflow),
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
}

/// The first `keep` bytes of `pipe`; the rest is read and dropped, so the tool never waits
/// on it.
async fn read_kept(pipe: Option<impl AsyncRead + Unpin>, keep: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let Some(mut pipe) = pipe else {
        return out;
    };
    let mut buf = vec![0u8; 16 << 10];
    loop {
        match pipe.read(&mut buf).await {
            Ok(0) | Err(_) => return out,
            Ok(n) => {
                let room = keep.saturating_sub(out.len()).min(n);
                out.extend_from_slice(&buf[..room]);
            }
        }
    }
}

/// `tempfile.TemporaryDirectory(prefix="ai-dlp-ocr-")`: a new folder of the process's own
/// in `base` (0700, made where nothing was: an existing name is never reused), removed
/// with all it holds when dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new(base: &Path) -> std::io::Result<TempDir> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let mut tries = 0;
        loop {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos());
            let dir = base.join(format!(
                "ai-dlp-ocr-{}-{}-{nanos:08x}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match crate::sys::make_dir(&dir, 0o700) {
                Ok(()) => return Ok(TempDir(dir)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && tries < 100 => {
                    tries += 1;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Python's slice `raw[a:b]`, clamped to the data.
fn slice(raw: &[u8], a: usize, b: usize) -> &[u8] {
    let a = a.min(raw.len());
    &raw[a..b.clamp(a, raw.len())]
}

/// `int.from_bytes(raw[a:b], "big")` (at most 4 bytes here).
fn be(raw: &[u8], a: usize, b: usize) -> u64 {
    slice(raw, a, b)
        .iter()
        .fold(0, |n, &byte| n << 8 | u64::from(byte))
}

/// `int.from_bytes(raw[a:b], "little")` (at most 4 bytes here).
fn le(raw: &[u8], a: usize, b: usize) -> u64 {
    slice(raw, a, b)
        .iter()
        .rev()
        .fold(0, |n, &byte| n << 8 | u64::from(byte))
}

/// `image_size`: (width, height) from a PNG, GIF, JPEG or WebP header, or None if not
/// recognised.
pub(crate) fn image_size(raw: &[u8]) -> Option<(u64, u64)> {
    if raw.starts_with(b"\x89PNG\r\n\x1a\n") && slice(raw, 12, 16) == b"IHDR" {
        return Some((be(raw, 16, 20), be(raw, 20, 24)));
    }
    if matches!(slice(raw, 0, 6), b"GIF87a" | b"GIF89a") {
        return Some((le(raw, 6, 8), le(raw, 8, 10)));
    }
    if slice(raw, 0, 4) == b"RIFF" && slice(raw, 8, 12) == b"WEBP" {
        match slice(raw, 12, 16) {
            b"VP8X" => return Some((1 + le(raw, 24, 27), 1 + le(raw, 27, 30))),
            b"VP8L" => {
                let b = le(raw, 21, 25);
                return Some((1 + (b & 0x3FFF), 1 + ((b >> 14) & 0x3FFF)));
            }
            b"VP8 " => return Some((le(raw, 26, 28) & 0x3FFF, le(raw, 28, 30) & 0x3FFF)),
            _ => {}
        }
    }
    if slice(raw, 0, 2) == b"\xff\xd8" {
        // JPEG: walk the segments to a start-of-frame marker.
        let mut i = 2;
        while i + 9 < raw.len() {
            if raw[i] != 0xFF {
                i += 1;
                continue;
            }
            let marker = raw[i + 1];
            if matches!(marker, 0xD8 | 0x01 | 0xD0..=0xD7) {
                i += 2;
                continue;
            }
            let length = be(raw, i + 2, i + 4) as usize;
            if (0xC0..=0xCF).contains(&marker) && !matches!(marker, 0xC4 | 0xC8 | 0xCC) {
                return Some((be(raw, i + 7, i + 9), be(raw, i + 5, i + 7)));
            }
            i += 2 + length;
        }
    }
    None
}

/// A whole number of ASCII digits (as `str.isdigit()` then `int()` on pdfimages' and
/// pdfinfo's ASCII output), saturating instead of growing without bound.
fn number(s: &str) -> Option<u128> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then(|| {
        s.bytes().fold(0u128, |n, b| {
            n.saturating_mul(10).saturating_add(u128::from(b - b'0'))
        })
    })
}

/// Python's `str.split()`.
fn words(line: &str) -> Vec<&str> {
    line.split(crate::pytext::is_space)
        .filter(|w| !w.is_empty())
        .collect()
}

/// `image_listing`: (page, width, height) of every embedded image, from `pdfimages -list`
/// output (two header lines, then one line per image).
pub(crate) fn image_listing(listing: &str) -> Vec<(u128, u128, u128)> {
    py_splitlines_str(listing)
        .into_iter()
        .skip(2)
        .filter_map(|line| {
            let cols = words(line);
            if cols.len() < 5 {
                return None;
            }
            Some((number(cols[0])?, number(cols[3])?, number(cols[4])?))
        })
        .collect()
}

/// A number as `-?[\d.]+` matches it and `float()` reads it.
fn box_number(s: &str) -> Option<f64> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    s.parse().ok()
}

/// `page_sizes`: {page: (width, height) in points as rendered} from `pdfinfo -box -f 1 -l N`
/// output. The larger of the MediaBox and CropBox in each direction (whichever box a
/// renderer uses, the page fits), the sides swapped for pages rotated 90 or 270 degrees.
pub(crate) fn page_sizes(info: &str) -> HashMap<u128, (f64, f64)> {
    let mut boxes: HashMap<u128, Vec<(f64, f64)>> = HashMap::new();
    let mut rot: HashMap<u128, i128> = HashMap::new();
    for line in info.split('\n') {
        let cols = words(line);
        if cols.len() < 4 || cols[0] != "Page" || !line.starts_with("Page") {
            continue;
        }
        let Some(page) = number(cols[1]) else {
            continue;
        };
        match cols[2] {
            "MediaBox:" | "CropBox:" if cols.len() >= 7 => {
                let n: Option<Vec<f64>> = cols[3..7].iter().map(|c| box_number(c)).collect();
                if let Some(n) = n {
                    boxes
                        .entry(page)
                        .or_default()
                        .push(((n[2] - n[0]).abs(), (n[3] - n[1]).abs()));
                }
            }
            "rot:" => {
                // `-?\d+` from the start of the word.
                let word = cols[3];
                let (sign, digits) = match word.strip_prefix('-') {
                    Some(rest) => (-1, rest),
                    None => (1, word),
                };
                let end = digits
                    .find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(digits.len());
                if let Some(n) = number(&digits[..end]) {
                    let n = i128::try_from(n).unwrap_or(i128::MAX);
                    rot.insert(page, (sign * n).rem_euclid(360));
                }
            }
            _ => {}
        }
    }
    boxes
        .into_iter()
        .map(|(page, dims)| {
            let w = dims.iter().map(|d| d.0).fold(f64::MIN, f64::max);
            let h = dims.iter().map(|d| d.1).fold(f64::MIN, f64::max);
            let size = match rot.get(&page) {
                Some(90 | 270) => (h, w),
                _ => (w, h),
            };
            (page, size)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    /// A scratch folder with `bin/` for fake tools and `runs`, where each fake tool writes a
    /// line per run.
    struct Scratch {
        dir: PathBuf,
    }

    impl Scratch {
        fn new(name: &str) -> Scratch {
            let dir = std::env::temp_dir().join(format!("ocr-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("bin")).unwrap();
            std::fs::create_dir_all(dir.join("tmp")).unwrap();
            std::fs::write(dir.join("runs"), "").unwrap();
            Scratch { dir }
        }

        /// A fake tool: logs `<name> <args>` to `runs`, then runs `body` (sh).
        fn tool(&self, name: &str, body: &str) -> &Scratch {
            let file = self.dir.join("bin").join(name);
            let runs = self.dir.join("runs");
            let script = format!(
                "#!/bin/sh\necho \"{name} $*\" >> '{}'\n{body}\n",
                runs.display()
            );
            std::fs::write(&file, script).unwrap();
            crate::test_support::set_mode(&file, 0o755);
            self
        }

        /// The tools as the proxy finds them, with only `bin/` as PATH.
        fn tools(&self) -> OcrTools {
            let path = self.dir.join("bin").into_os_string().into_string().unwrap();
            let vars = crate::test_support::vars(&self.dir, &[("PATH", Some(path))]);
            crate::Config::from_vars(self.dir.clone(), vars)
                .unwrap()
                .ocr_tools
        }

        fn ocr(&self) -> Ocr {
            Ocr::new(self.tools()).in_folder(self.tmp())
        }

        /// Where this scratch's OCR makes its PDF folders.
        fn tmp(&self) -> PathBuf {
            self.dir.join("tmp")
        }

        /// The PDF folders left behind (none, ever).
        fn left(&self) -> Vec<String> {
            std::fs::read_dir(self.tmp())
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        }

        /// The runs logged, the scratch paths written as their last component.
        fn runs(&self) -> Vec<String> {
            std::fs::read_to_string(self.dir.join("runs"))
                .unwrap()
                .lines()
                .map(|line| {
                    line.split(' ')
                        .map(|w| match w.contains("/ai-dlp-ocr-") {
                            true => w
                                .rsplit_once("/ai-dlp-ocr-")
                                .unwrap()
                                .1
                                .split_once('/')
                                .map_or(w, |(_, rest)| rest),
                            false => w,
                        })
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .collect()
        }

        fn path(&self, leaf: &str) -> String {
            self.dir.join(leaf).display().to_string()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// A PNG header claiming `w` x `h` pixels, `salt` making each one a file of its own.
    fn png(w: u32, h: u32, salt: u32) -> Vec<u8> {
        let mut raw = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
        raw.extend_from_slice(&w.to_be_bytes());
        raw.extend_from_slice(&h.to_be_bytes());
        raw.extend_from_slice(&salt.to_be_bytes());
        raw
    }

    fn texts(media: &MediaText) -> Vec<String> {
        media
            .iter()
            .map(|(_, t)| String::from_utf8(t.to_vec()).unwrap())
            .collect()
    }

    fn notes(notes: &[Vec<u8>]) -> Vec<String> {
        notes
            .iter()
            .map(|n| String::from_utf8(n.clone()).unwrap())
            .collect()
    }

    /// Whether process `pid` is gone, reaped too (no zombie): polled up to 5 s.
    fn ended(pid: &str) -> bool {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                Err(_) => return true,
                Ok(_) if Instant::now() > until => return false,
                Ok(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    }

    #[test]
    fn image_size_reads_headers_as_0_6_0() {
        assert_eq!(image_size(&png(640, 480, 0)), Some((640, 480)));
        assert_eq!(image_size(b"GIF89a\x40\x01\xf0\x00"), Some((320, 240)));
        // WebP: VP8X (24-bit sizes minus one), VP8L (14-bit fields), VP8 (14-bit).
        let mut vp8x = b"RIFF\0\0\0\0WEBPVP8X\0\0\0\0\0\0\0\0".to_vec();
        vp8x.extend_from_slice(&[0x7f, 0x02, 0x00, 0xdf, 0x01, 0x00]);
        assert_eq!(image_size(&vp8x), Some((640, 480)));
        let mut vp8l = b"RIFF\0\0\0\0WEBPVP8L\0\0\0\0\x2f".to_vec();
        let bits: u32 = 639 | (479 << 14);
        vp8l.extend_from_slice(&bits.to_le_bytes());
        assert_eq!(image_size(&vp8l), Some((640, 480)));
        let mut vp8 = b"RIFF\0\0\0\0WEBPVP8 \0\0\0\0\0\0\0\0\0\0".to_vec();
        vp8.extend_from_slice(&[0x80, 0x02, 0xe0, 0x01]);
        assert_eq!(image_size(&vp8), Some((640, 480)));
        // JPEG: an APP0 segment, then a baseline start of frame (height, then width).
        let mut jpeg = b"\xff\xd8\xff\xe0\x00\x04ab".to_vec();
        jpeg.extend_from_slice(b"\xff\xc0\x00\x11\x08\x01\xe0\x02\x80\x03\0\0\0\0");
        assert_eq!(image_size(&jpeg), Some((640, 480)));
        // A Huffman table (C4) is not a frame.
        let mut dht = b"\xff\xd8\xff\xc4\x00\x04ab".to_vec();
        dht.extend_from_slice(b"\xff\xc2\x00\x11\x08\x00\x10\x00\x20\x03\0\0\0\0");
        assert_eq!(image_size(&dht), Some((32, 16)));
        assert_eq!(image_size(b"%PDF-1.7"), None);
        assert_eq!(image_size(b"\x89PNG\r\n\x1a\n"), None);
        // Cut short: Python's slices give what is there.
        assert_eq!(image_size(b"GIF87a\x10"), Some((16, 0)));
    }

    #[test]
    fn pdf_listings_parse_as_0_6_0() {
        let listing = "page   num  type   width height color comp bpc  enc interp  object ID\n\
                       ----------------------------------------------------------------\n   \
                       1     0 image     300    60  gray    1   8  image  no         8  0\n   \
                       3     1 smask    1200  900  gray    1   8  image  no         9  0\n\
                       junk line\n";
        assert_eq!(image_listing(listing), vec![(1, 300, 60), (3, 1200, 900)]);
        let info = "Pages:           2\n\
                    Page    1 rot:   0\n\
                    Page    1 MediaBox:      0.00     0.00   612.00   792.00\n\
                    Page    1 CropBox:      10.00    10.00   600.00   800.00\n\
                    Page    2 rot:   -90\n\
                    Page    2 MediaBox:      0.00     0.00   612.00   792.00\n\
                    Page    2 BleedBox:      0.00     0.00  9999.00  9999.00\n \
                    Page    3 MediaBox:      0.00     0.00   1.00   1.00\n";
        let sizes = page_sizes(info);
        assert_eq!(sizes.get(&1), Some(&(612.0, 792.0)));
        // -90 is 270: the sides swap.
        assert_eq!(sizes.get(&2), Some(&(792.0, 612.0)));
        // Not at the start of a line.
        assert_eq!(sizes.get(&3), None);
        assert_eq!(sizes.len(), 2);
    }

    #[cfg_attr(windows, ignore = "its tools are shell scripts")]
    #[test]
    fn tools_are_found_on_path() {
        let s = Scratch::new("find");
        s.tool("tesseract", "").tool("pdfinfo", "");
        let tools = s.tools();
        assert_eq!(tools.tesseract, Some(s.dir.join("bin").join("tesseract")));
        assert_eq!(tools.pdfinfo, Some(s.dir.join("bin").join("pdfinfo")));
        assert_eq!(tools.pdftotext, None);
        assert!(s.ocr().available());
        // PATH empty: no tools; unset: the system's default path.
        let vars = crate::test_support::vars(&s.dir, &[("PATH", Some(String::new()))]);
        let config = crate::Config::from_vars(s.dir.clone(), vars).unwrap();
        assert_eq!(config.ocr_tools, OcrTools::default());
        let vars = crate::test_support::vars(&s.dir, &[]);
        let config = crate::Config::from_vars(s.dir.clone(), vars).unwrap();
        assert_eq!(
            config.ocr_tools,
            OcrTools::find(Some("/bin:/usr/bin".into()))
        );
    }

    /// An image whose header claims more than `OCR_MAX_PIXELS` is not given to tesseract.
    #[cfg_attr(windows, ignore = "its tools are shell scripts")]
    #[tokio::test(flavor = "multi_thread")]
    async fn image_over_the_pixel_limit_is_not_read() {
        let s = Scratch::new("pixels");
        s.tool("tesseract", "cat >/dev/null; echo text");
        let (media, got) = s.ocr().media_all(&[png(7000, 7000, 1)]).await;
        assert!(media.is_empty());
        assert_eq!(
            notes(&got),
            [
                "image/PDF sent without OCR: image of 7000x7000 pixels is too large to check for secrets"
            ]
        );
        assert!(s.runs().is_empty(), "tesseract ran: {:?}", s.runs());
        // At the limit it is read.
        let (media, got) = s.ocr().media_all(&[png(8000, 5000, 2)]).await;
        assert_eq!(texts(&media), ["text\n"]);
        assert!(got.is_empty());
    }

    /// A tool that hangs is killed at the tool timeout; the request's OCR goes on.
    #[cfg_attr(windows, ignore = "its tools are shell scripts")]
    #[tokio::test(flavor = "multi_thread")]
    async fn hanging_tool_is_killed_at_the_timeout() {
        let s = Scratch::new("hang");
        let pid = s.path("pid");
        s.tool("tesseract", &format!("echo $$ > '{pid}'\nexec sleep 30"));
        let ocr = Ocr::with_limits(s.tools(), Duration::from_secs(1), Duration::from_secs(60))
            .in_folder(s.tmp());
        let started = Instant::now();
        let (media, got) = ocr.media_all(&[png(10, 10, 1), png(10, 10, 2)]).await;
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{:?}",
            started.elapsed()
        );
        assert!(media.is_empty());
        assert_eq!(
            notes(&got),
            ["image/PDF sent without OCR: tesseract timed out reading an image or PDF"]
        );
        assert_eq!(s.runs().len(), 2, "both images were tried");
        let pid = std::fs::read_to_string(&pid).unwrap();
        assert!(ended(pid.trim()), "the tool still runs");
    }

    /// `OCR_REQUEST_DEADLINE`: what runs then is killed, the rest is not read, one note.
    #[cfg_attr(windows, ignore = "its tools are shell scripts")]
    #[tokio::test(flavor = "multi_thread")]
    async fn request_deadline_stops_the_ocr() {
        let s = Scratch::new("deadline");
        let pid = s.path("pid");
        s.tool("tesseract", &format!("echo $$ > '{pid}'\nexec sleep 30"));
        let ocr = Ocr::with_limits(s.tools(), Duration::from_secs(60), Duration::from_secs(1))
            .in_folder(s.tmp());
        let started = Instant::now();
        let (media, got) = ocr.media_all(&[png(10, 10, 1), png(10, 10, 2)]).await;
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{:?}",
            started.elapsed()
        );
        assert!(media.is_empty());
        assert_eq!(
            notes(&got),
            ["OCR stopped after 1 s; remaining images/PDFs sent without OCR"]
        );
        assert_eq!(s.runs().len(), 1, "the second image is not read");
        let pid = std::fs::read_to_string(&pid).unwrap();
        assert!(ended(pid.trim()), "the tool still runs");
    }

    /// A PDF with more than `OCR_MAX_PAGES` pages to OCR is refused before any rendering.
    #[cfg_attr(windows, ignore = "its tools are shell scripts")]
    #[tokio::test(flavor = "multi_thread")]
    async fn pdf_with_too_many_pages_is_not_rendered() {
        let s = Scratch::new("pages");
        s.tool("tesseract", "cat >/dev/null; echo text")
            .tool(
                "pdftotext",
                "i=0; while [ $i -lt 21 ]; do printf 'page\\f'; i=$((i+1)); done",
            )
            .tool("pdfimages", "printf 'page num\\n----\\n'")
            .tool("pdfinfo", "")
            .tool("pdftoppm", "");
        let (media, got) = s.ocr().media_all(&[b"%PDF-1.7 many pages".to_vec()]).await;
        assert!(media.is_empty());
        assert_eq!(
            notes(&got),
            [
                "image/PDF sent without OCR: PDF has 21 pages with images or without text; OCR is \
              limited to 20"
            ]
        );
        assert_eq!(
            s.runs(),
            ["pdftotext -layout in.pdf -", "pdfimages -list in.pdf"]
        );
        assert!(s.left().is_empty(), "left behind: {:?}", s.left());
    }

    /// A PDF within the limits: the tools 0.6.0 runs, with its arguments, in its order.
    #[cfg_attr(windows, ignore = "its tools are shell scripts")]
    #[tokio::test(flavor = "multi_thread")]
    async fn pdf_tools_run_with_0_6_0_arguments() {
        let s = Scratch::new("pdf");
        s.tool("tesseract", "cat >/dev/null; echo seen")
            .tool("pdftotext", "printf 'short\\f'")
            .tool(
                "pdfimages",
                "case $1 in\n-list) printf 'page num\\n----\\n   1     0 image     300    60  \
                 gray\\n';;\n-png) for a; do last=$a; done; printf x > \"$last-000.png\";;\nesac",
            )
            .tool(
                "pdfinfo",
                "printf 'Page    1 rot:   0\\nPage    1 MediaBox:  0.00 0.00 300.00 60.00\\n'",
            )
            .tool(
                "pdftoppm",
                "for a; do last=$a; done; printf x > \"$last.png\"",
            );
        let (media, got) = s.ocr().media_all(&[b"%PDF-1.7 one page".to_vec()]).await;
        assert!(got.is_empty(), "{:?}", notes(&got));
        assert_eq!(texts(&media), ["short\u{c}\nseen\n\nseen\n"]);
        assert_eq!(
            s.runs(),
            [
                "pdftotext -layout in.pdf -",
                "pdfimages -list in.pdf",
                "pdfinfo -box -f 1 -l 1 in.pdf",
                // 300 and 60 points at 200 dpi, rounded up.
                "pdftoppm -f 1 -l 1 -r 200 -x 0 -y 0 -W 834 -H 167 -png -singlefile in.pdf p1",
                "tesseract stdin stdout -l eng",
                "pdfimages -png in.pdf images/img",
                "tesseract stdin stdout -l eng",
            ]
        );
    }

    /// `OCR_MAX_ITEMS` new files per request; the rest are noted.
    #[cfg_attr(windows, ignore = "its tools are shell scripts")]
    #[tokio::test(flavor = "multi_thread")]
    async fn more_than_max_items_are_noted() {
        let s = Scratch::new("items");
        s.tool("tesseract", "cat >/dev/null; echo text");
        let media: Vec<Vec<u8>> = (0..22).map(|n| png(10, 10, n)).collect();
        let (read, got) = s.ocr().media_all(&media).await;
        assert_eq!(read.len(), 20);
        assert_eq!(
            notes(&got),
            ["2 images/PDFs sent without OCR (limit 20 per request)"]
        );
        assert_eq!(s.runs().len(), 20);
        // Keys are the files' digests, in their order.
        for (n, (key, _)) in read.iter().enumerate() {
            assert_eq!(key[..], aidlp_scan::redact::digest(&media[n])[..]);
        }
    }

    /// Without tesseract nothing is read and nothing noted (0.6.0); without poppler a PDF
    /// is noted.
    #[cfg_attr(windows, ignore = "its tools are shell scripts")]
    #[tokio::test(flavor = "multi_thread")]
    async fn missing_tools() {
        let s = Scratch::new("missing");
        let ocr = s.ocr();
        assert!(!ocr.available());
        let (media, got) = ocr.media_all(&[png(10, 10, 1), b"%PDF-1.4".to_vec()]).await;
        assert!(media.is_empty() && got.is_empty());
        s.tool("tesseract", "cat >/dev/null; echo text");
        let (media, got) = s
            .ocr()
            .media_all(&[png(10, 10, 1), b"%PDF-1.4".to_vec()])
            .await;
        assert_eq!(texts(&media), ["text\n"]);
        assert_eq!(
            notes(&got),
            [
                "image/PDF sent without OCR: PDF text cannot be checked: poppler (pdftotext, \
              pdftoppm, pdfimages, pdfinfo) is not installed"
            ]
        );
    }

    /// A file read once is not read again; cached files come first.
    #[cfg_attr(windows, ignore = "its tools are shell scripts")]
    #[tokio::test(flavor = "multi_thread")]
    async fn cache_hit_runs_no_tool() {
        let s = Scratch::new("cache");
        s.tool("tesseract", "cat >/dev/null; echo text");
        let ocr = s.ocr();
        let (one, two) = (png(10, 10, 1), png(10, 10, 2));
        let (first, _) = ocr.media_all(std::slice::from_ref(&one)).await;
        assert_eq!(s.runs().len(), 1);
        let (again, got) = ocr
            .media_all(&[two.clone(), one.clone(), one.clone()])
            .await;
        assert!(got.is_empty());
        assert_eq!(s.runs().len(), 2, "only the new image was read");
        assert_eq!(again[0], first[0], "the cached one first");
        assert_eq!(again[1].0[..], aidlp_scan::redact::digest(&two)[..]);
        assert_eq!(again.len(), 2);
    }

    /// A tool that fails: its error output, stripped and cut at 160 characters, in the note.
    #[cfg_attr(windows, ignore = "its tools are shell scripts")]
    #[tokio::test(flavor = "multi_thread")]
    async fn failing_tool_is_noted() {
        let s = Scratch::new("fail");
        s.tool(
            "tesseract",
            &format!(
                "cat >/dev/null; printf '  bad image {} \\n' >&2; exit 1",
                "x".repeat(300)
            ),
        );
        let (media, got) = s.ocr().media_all(&[png(10, 10, 1)]).await;
        assert!(media.is_empty());
        let got = notes(&got);
        let expected = format!(
            "image/PDF sent without OCR: tesseract could not read an image or PDF: bad image {}",
            "x".repeat(150)
        );
        // Notes are cut at 200 characters, as 0.6.0's `_note`.
        assert_eq!(got, [expected.chars().take(200).collect::<String>()]);
    }

    /// Output past the limit: the tool is killed and the file noted.
    #[cfg_attr(windows, ignore = "its tools are shell scripts")]
    #[tokio::test(flavor = "multi_thread")]
    async fn huge_output_is_cut_off() {
        let s = Scratch::new("huge");
        let pid = s.path("pid");
        s.tool(
            "tesseract",
            &format!("echo $$ > '{pid}'\ncat >/dev/null; exec yes"),
        );
        let ocr = Ocr::with_limits(s.tools(), Duration::from_secs(30), Duration::from_secs(60))
            .in_folder(s.tmp());
        let started = Instant::now();
        let (media, got) = ocr.media_all(&[png(10, 10, 1)]).await;
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(media.is_empty());
        assert_eq!(
            notes(&got),
            [
                "image/PDF sent without OCR: tesseract could not read an image or PDF: output \
              larger than 8388608 bytes"
            ]
        );
        let pid = std::fs::read_to_string(&pid).unwrap();
        assert!(ended(pid.trim()), "the tool still runs");
    }

    /// `_limit_resources`: the tool runs with `OCR_MEMORY` of address space and no file
    /// over `OCR_FILE_SIZE`.
    #[cfg_attr(not(target_os = "linux"), ignore = "reads /proc")]
    #[tokio::test(flavor = "multi_thread")]
    async fn tools_run_under_the_resource_limits() {
        let s = Scratch::new("limits");
        s.tool("tesseract", "cat >/dev/null; cat /proc/self/limits");
        let (media, _) = s.ocr().media_all(&[png(10, 10, 1)]).await;
        let limits = texts(&media).remove(0);
        let line = |name: &str| {
            limits
                .lines()
                .find(|l| l.starts_with(name))
                .unwrap()
                .split_whitespace()
                .skip(name.split(' ').count())
                .take(2)
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert_eq!(line("Max address space"), "2147483648 2147483648");
        assert_eq!(line("Max file size"), "536870912 536870912");
    }

    /// The machine's OCR tools and ImageMagick, when all are installed.
    fn real_tools() -> Option<(OcrTools, PathBuf)> {
        let path = std::env::var_os("PATH")?;
        let tools = OcrTools::find(Some(path.clone()));
        let magick = ["magick", "convert"].iter().find_map(|m| {
            std::env::split_paths(&path)
                .map(|d| d.join(m))
                .find(|p| p.is_file())
        });
        let all = tools.tesseract.is_some()
            && tools.pdftotext.is_some()
            && tools.pdftoppm.is_some()
            && tools.pdfimages.is_some()
            && tools.pdfinfo.is_some();
        match (all, magick) {
            (true, Some(magick)) => Some((tools, magick)),
            _ => {
                eprintln!("skipped: tesseract, poppler or ImageMagick is not installed");
                None
            }
        }
    }

    /// The machine's own tools, when installed: an image and a PDF of it are read.
    #[tokio::test(flavor = "multi_thread")]
    async fn real_tools_read_an_image_and_a_pdf() {
        let Some((tools, magick)) = real_tools() else {
            return;
        };
        let s = Scratch::new("real");
        let (png, pdf) = (s.dir.join("t.png"), s.dir.join("t.pdf"));
        let made = std::process::Command::new(&magick)
            .args([
                "-size",
                "600x100",
                "xc:white",
                "-fill",
                "black",
                "-pointsize",
                "40",
            ])
            .args(["-annotate", "+10+60", "Hello World"])
            .arg(&png)
            .status()
            .unwrap();
        assert!(made.success());
        assert!(
            std::process::Command::new(&magick)
                .arg(&png)
                .arg(&pdf)
                .status()
                .unwrap()
                .success()
        );
        let ocr = Ocr::new(tools);
        let (media, got) = ocr
            .media_all(&[std::fs::read(&png).unwrap(), std::fs::read(&pdf).unwrap()])
            .await;
        assert!(got.is_empty(), "{:?}", notes(&got));
        let read = texts(&media);
        assert_eq!(read.len(), 2);
        for text in read {
            assert!(text.contains("Hello World"), "{text:?}");
        }
    }

    /// The machine's own tools, when installed, on what a PDF bomb looks like: more pages
    /// to OCR than `OCR_MAX_PAGES`, and a page too large to render at `OCR_DPI`.
    #[tokio::test(flavor = "multi_thread")]
    async fn real_tools_refuse_pdf_bombs() {
        let Some((tools, magick)) = real_tools() else {
            return;
        };
        let s = Scratch::new("bombs");
        let (pages, big) = (s.dir.join("pages.pdf"), s.dir.join("big.pdf"));
        let mut cmd = std::process::Command::new(&magick);
        for _ in 0..21 {
            cmd.args(["-size", "10x10", "xc:white"]);
        }
        assert!(cmd.arg(&pages).status().unwrap().success());
        let made = std::process::Command::new(&magick)
            .args(["-size", "3000x3000", "xc:white"])
            .arg(&big)
            .status()
            .unwrap();
        assert!(made.success());
        let ocr = Ocr::new(tools);
        let started = Instant::now();
        let (media, got) = ocr
            .media_all(&[std::fs::read(&pages).unwrap(), std::fs::read(&big).unwrap()])
            .await;
        assert!(started.elapsed() < Duration::from_secs(30));
        assert!(media.is_empty(), "{:?}", texts(&media));
        assert_eq!(
            notes(&got),
            [
                "image/PDF sent without OCR: PDF has 21 pages with images or without text; OCR \
                 is limited to 20",
                "image/PDF sent without OCR: PDF page 1 is too large to check for secrets at \
                 200 dpi",
            ]
        );
    }
    /// The request's OCR text is at most its limit: a file whose text would pass it is
    /// noted (its tool stopped at what was left), and tesseract's output alone is at most
    /// 8 MiB.
    #[cfg_attr(windows, ignore = "its tools are shell scripts")]
    #[tokio::test(flavor = "multi_thread")]
    async fn requests_text_is_capped() {
        let s = Scratch::new("textcap");
        s.tool(
            "tesseract",
            "cat >/dev/null; head -c 716800 /dev/zero | tr '\\0' a",
        );
        let ocr = s.ocr();
        let read = ocr
            .media(&[png(10, 10, 1), png(10, 10, 2)], 1 << 20, ocr.deadline())
            .await;
        assert_eq!(read.media_text.len(), 1);
        assert_eq!(read.media_text[0].1.len(), 716800);
        assert_eq!(
            notes(&read.notes),
            [
                "image/PDF sent without OCR: the request's OCR text passed 1 MiB (the decoding \
              limit)"
            ]
        );
        // The cached text counts too.
        let read = ocr.media(&[png(10, 10, 1)], 1000, ocr.deadline()).await;
        assert!(read.media_text.is_empty());
        assert_eq!(read.notes.len(), 1);
    }

    /// pdftotext's output is read up to what is left of the request's limit.
    #[cfg_attr(windows, ignore = "its tools are shell scripts")]
    #[tokio::test(flavor = "multi_thread")]
    async fn pdftotext_output_is_capped() {
        let s = Scratch::new("pdfcap");
        let pid = s.path("pid");
        s.tool("tesseract", "cat >/dev/null; echo text")
            .tool(
                "pdftotext",
                &format!("echo $$ > '{pid}'\nexec head -c 3000000 /dev/zero"),
            )
            .tool("pdfimages", "printf 'page num\\n----\\n'")
            .tool("pdfinfo", "")
            .tool("pdftoppm", "");
        let ocr = s.ocr();
        let read = ocr
            .media(&[b"%PDF-1.7 big text".to_vec()], 1 << 20, ocr.deadline())
            .await;
        assert!(read.media_text.is_empty());
        assert_eq!(
            notes(&read.notes),
            [
                "image/PDF sent without OCR: the request's OCR text passed 1 MiB (the decoding \
              limit)"
            ]
        );
        assert_eq!(s.runs(), ["pdftotext -layout in.pdf -"]);
        let pid = std::fs::read_to_string(&pid).unwrap();
        assert!(ended(pid.trim()), "the tool still runs");
        assert!(s.left().is_empty(), "left behind: {:?}", s.left());
    }

    /// A tool that writes a lot before it reads its input does not deadlock with the
    /// writing of a large image to it.
    #[cfg_attr(windows, ignore = "its tools are shell scripts")]
    #[tokio::test(flavor = "multi_thread")]
    async fn no_pipe_deadlock() {
        let s = Scratch::new("pipes");
        s.tool(
            "tesseract",
            "head -c 1048576 /dev/zero | tr '\\0' a; cat >/dev/null; echo",
        );
        let mut big = png(10, 10, 1);
        big.resize(24_000_000, 0);
        let started = Instant::now();
        let (media, got) = s.ocr().media_all(&[big]).await;
        assert!(got.is_empty(), "{:?}", notes(&got));
        assert_eq!(media[0].1.len(), 1048577);
        assert!(started.elapsed() < Duration::from_secs(30));
    }

    /// The PDF's folder is removed after the request deadline and after a tool timeout,
    /// even while the tool was writing into it: the tool is stopped and waited for first.
    #[cfg_attr(windows, ignore = "its tools are shell scripts")]
    #[tokio::test(flavor = "multi_thread")]
    async fn no_folder_is_left_behind() {
        let s = Scratch::new("folders");
        // Files written into the PDF's folder until it is killed.
        s.tool(
            "pdftotext",
            "d=$(dirname \"$2\"); i=0\nwhile :; do : > \"$d/f$i\"; i=$((i+1)); sleep 0.01; done",
        )
        .tool("tesseract", "cat >/dev/null; echo text")
        .tool("pdfimages", "")
        .tool("pdfinfo", "")
        .tool("pdftoppm", "");
        let deadline = Ocr::with_limits(s.tools(), Duration::from_secs(60), Duration::from_secs(1))
            .in_folder(s.tmp());
        let (_, got) = deadline.media_all(&[b"%PDF-1.7 a".to_vec()]).await;
        assert_eq!(
            notes(&got),
            ["OCR stopped after 1 s; remaining images/PDFs sent without OCR"]
        );
        // Removed once the killed tool is reaped (off the request's path), and not made
        // again after.
        let until = Instant::now() + Duration::from_secs(5);
        while !s.left().is_empty() && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(s.left().is_empty(), "left behind: {:?}", s.left());
        let timeout = Ocr::with_limits(s.tools(), Duration::from_secs(1), Duration::from_secs(60))
            .in_folder(s.tmp());
        let (_, got) = timeout.media_all(&[b"%PDF-1.7 b".to_vec()]).await;
        assert_eq!(
            notes(&got),
            ["image/PDF sent without OCR: pdftotext timed out reading an image or PDF"]
        );
        assert!(s.left().is_empty(), "left behind: {:?}", s.left());
    }
}
