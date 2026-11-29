//! Splitting a command line into tokens the way its shell would, and naming the program it runs.

pub(super) fn image_name(image: &str) -> String {
    let name = image.rsplit(['/', '\\']).next().unwrap_or(image);
    let name = if name.to_ascii_lowercase().ends_with(".exe") {
        &name[..name.len() - 4]
    } else {
        name
    };
    name.to_ascii_lowercase()
}

pub(super) fn uses_windows_quotes(image: &str) -> bool {
    image.contains('\\') || image.to_ascii_lowercase().ends_with(".exe")
}

/// The byte ranges of `input`'s words as its shell splits them: Windows quoting (`"` only,
/// backslashes escape a quote) or POSIX (`'`, `"` and backslash escapes). When a quote is
/// left open, the words from the one it opened are split on whitespace alone, so a stray
/// quote cannot hide the secrets after it in one unreadable token.
pub(super) fn token_ranges(input: &str, windows: bool) -> Vec<(usize, usize)> {
    let mut tokenizer = Tokenizer::new(input.as_bytes());
    while let Some(&byte) = tokenizer.bytes.get(tokenizer.position) {
        if tokenizer.token_start.is_none() && byte.is_ascii_whitespace() {
            tokenizer.position += 1;
            continue;
        }
        tokenizer.token_start.get_or_insert(tokenizer.position);
        if windows {
            tokenizer.step_windows(byte);
        } else {
            tokenizer.step_posix(byte);
        }
    }
    tokenizer.finish()
}

struct Tokenizer<'a> {
    bytes: &'a [u8],
    position: usize,
    token_start: Option<usize>,
    quote: Option<u8>,
    /// Where the token that opened the last quote starts.
    quoted_token_start: Option<usize>,
    ranges: Vec<(usize, usize)>,
}

impl<'a> Tokenizer<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            position: 0,
            token_start: None,
            quote: None,
            quoted_token_start: None,
            ranges: Vec::new(),
        }
    }

    fn step_windows(&mut self, byte: u8) {
        match byte {
            b'\\' => self.skip_backslash_run(),
            b'"' => {
                self.toggle_double_quote();
                self.position += 1;
            }
            _ => {
                if byte.is_ascii_whitespace() && self.quote.is_none() {
                    self.end_token();
                }
                self.position += 1;
            }
        }
    }

    /// A run of backslashes before a `"` escapes it when the run is odd; an even run is
    /// escaped backslashes and the quote then opens or closes a quoted part.
    fn skip_backslash_run(&mut self) {
        let run_start = self.position;
        while self.bytes.get(self.position) == Some(&b'\\') {
            self.position += 1;
        }
        if self.bytes.get(self.position) != Some(&b'"') {
            return;
        }
        if (self.position - run_start).is_multiple_of(2) {
            self.toggle_double_quote();
        }
        self.position += 1;
    }

    fn toggle_double_quote(&mut self) {
        if self.quote.take().is_none() {
            self.open_quote(b'"');
        }
    }

    fn open_quote(&mut self, quote: u8) {
        self.quote = Some(quote);
        self.quoted_token_start = self.token_start;
    }

    fn step_posix(&mut self, byte: u8) {
        if byte == b'\\' {
            self.position = (self.position + 2).min(self.bytes.len());
            return;
        }
        match self.quote {
            Some(active) if byte == active => self.quote = None,
            Some(_) => {}
            None if matches!(byte, b'\'' | b'"') => self.open_quote(byte),
            None if byte.is_ascii_whitespace() => self.end_token(),
            None => {}
        }
        self.position += 1;
    }

    fn end_token(&mut self) {
        if let Some(start) = self.token_start.take() {
            self.ranges.push((start, self.position));
        }
    }

    fn finish(mut self) -> Vec<(usize, usize)> {
        match (self.quote, self.quoted_token_start) {
            (None, _) => {
                self.end_token();
                self.ranges
            }
            (Some(_), Some(quoted_start)) => self.split_on_whitespace_from(quoted_start),
            (Some(_), None) => self.ranges,
        }
    }

    fn split_on_whitespace_from(mut self, from: usize) -> Vec<(usize, usize)> {
        self.ranges.retain(|&(start, _)| start < from);
        let mut position = from;
        while let Some(start) =
            (position..self.bytes.len()).find(|&i| !self.bytes[i].is_ascii_whitespace())
        {
            position = (start..self.bytes.len())
                .find(|&i| self.bytes[i].is_ascii_whitespace())
                .unwrap_or(self.bytes.len());
            self.ranges.push((start, position));
        }
        self.ranges
    }
}

pub(super) fn trim_quotes(input: &str, start: usize, end: usize) -> (usize, usize) {
    if end > start + 1 {
        let bytes = input.as_bytes();
        if matches!(bytes[start], b'\'' | b'"') && bytes[end - 1] == bytes[start] {
            return (start + 1, end - 1);
        }
    }
    (start, end)
}
