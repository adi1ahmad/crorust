#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IntervalToken {
    Open(bool),
    Comma,
    Close(bool),
    Version(String),
}

pub struct IntervalLexer<I> {
    buffer: String,
    last: Option<IntervalToken>,
    has_emitted_open: bool,
    iter: I,
}

impl<I: Iterator<Item = char>> IntervalLexer<I> {
    pub fn new(iter: I) -> Self {
        Self {
            buffer: String::new(),
            last: None,
            has_emitted_open: false,
            iter,
        }
    }
}

impl<I: Iterator<Item = char>> Iterator for IntervalLexer<I> {
    type Item = IntervalToken;

    fn next(&mut self) -> Option<IntervalToken> {
        if let Some(last) = self.last.take() {
            return Some(last);
        }
        loop {
            let token = if let Some(c) = self.iter.next() {
                if c.is_ascii_whitespace() && self.buffer.is_empty() {
                    continue;
                }
                let is_opening = !self.has_emitted_open && self.buffer.is_empty();
                Some(match c {
                    '[' if is_opening => {
                        self.has_emitted_open = true;
                        IntervalToken::Open(true)
                    }
                    '(' if is_opening => {
                        self.has_emitted_open = true;
                        IntervalToken::Open(false)
                    }
                    ']' if is_opening => {
                        self.has_emitted_open = true;
                        IntervalToken::Open(false)
                    }
                    '[' => {
                        self.has_emitted_open = false;
                        IntervalToken::Close(false)
                    }
                    ']' => {
                        self.has_emitted_open = false;
                        IntervalToken::Close(true)
                    }
                    ')' => {
                        self.has_emitted_open = false;
                        IntervalToken::Close(false)
                    }
                    ',' => IntervalToken::Comma,
                    _ => {
                        self.buffer.push(c);
                        continue;
                    }
                })
            } else {
                None
            };
            if self.buffer.is_empty() {
                return token;
            } else {
                let version = self.buffer.trim_end().to_string();
                self.buffer.clear();
                self.last = token;
                if version.is_empty() {
                    return self.last.take();
                }
                return Some(IntervalToken::Version(version));
            }
        }
    }
}
