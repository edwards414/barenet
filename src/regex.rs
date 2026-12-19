//! 小型正規表示式引擎。每個（指令、位置）最多走一次，所以時間與輸入長度成正比，
//! 惡意頁面沒辦法讓它指數爆炸。
//!
//! 支援：字面、`.`、`[...]`、`\d \s \w \b`、`^ $`、分組、`(?:)`、`|`、
//! `* + ? {m,n}` 與其非貪婪寫法，以及開頭的 `(?is)`。

#[derive(Clone, Debug)]
enum Item {
    Range(char, char),
    Digit,
    Space,
    Word,
}

#[derive(Clone, Debug)]
enum Node {
    Char(char),
    Any,
    Class(bool, Vec<Item>),
    Start,
    End,
    Boundary,
    Group(Option<usize>, Box<Node>),
    Sequence(Vec<Node>),
    Either(Vec<Node>),
    Repeat(Box<Node>, usize, Option<usize>, bool),
}

#[derive(Clone, Debug)]
enum Step {
    Char(char),
    Any,
    Class(bool, Vec<Item>),
    Start,
    End,
    Boundary,
    /// 先試第一個，失敗再試第二個。
    Split(usize, usize),
    Jump(usize),
    Save(usize),
    Match,
}

pub struct Regex {
    steps: Vec<Step>,
    groups: usize,
    ignore_case: bool,
    dot_all: bool,
}

#[derive(Clone, Debug)]
pub struct Captures<'t> {
    text: &'t str,
    spans: Vec<Option<(usize, usize)>>,
}

impl<'t> Captures<'t> {
    /// 第 0 組是整段；沒參與比對的組是 None。
    pub fn get(&self, group: usize) -> Option<&'t str> {
        let (start, end) = self.span(group)?;
        Some(&self.text[start..end])
    }

    pub fn span(&self, group: usize) -> Option<(usize, usize)> {
        if group < self.spans.len() {
            self.spans[group]
        } else {
            None
        }
    }
}

struct Parser {
    chars: Vec<char>,
    at: usize,
    groups: usize,
}

const MAX_REPEAT: usize = 1000;
const MAX_STEPS: usize = 20_000;

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.at).copied()
    }

    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn either(&mut self) -> Result<Node, String> {
        let mut branches = vec![self.sequence()?];
        while self.eat('|') {
            branches.push(self.sequence()?);
        }
        if branches.len() == 1 {
            return Ok(branches.remove(0));
        }
        Ok(Node::Either(branches))
    }

    fn sequence(&mut self) -> Result<Node, String> {
        let mut nodes: Vec<Node> = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            let atom = self.atom()?;
            nodes.push(self.repeated(atom)?);
        }
        Ok(Node::Sequence(nodes))
    }

    fn repeated(&mut self, atom: Node) -> Result<Node, String> {
        let (low, high) = match self.peek() {
            Some('*') => (0, None),
            Some('+') => (1, None),
            Some('?') => (0, Some(1)),
            Some('{') => {
                self.at += 1;
                let low = self.number()?;
                let high = if self.eat(',') {
                    if self.peek() == Some('}') {
                        None
                    } else {
                        Some(self.number()?)
                    }
                } else {
                    Some(low)
                };
                if self.peek() != Some('}') || high.is_some_and(|high| high < low) {
                    return Err("重複次數不合法".to_owned());
                }
                (low, high)
            }
            _ => return Ok(atom),
        };
        self.at += 1;
        let greedy = !self.eat('?');
        if matches!(self.peek(), Some('*' | '+' | '{')) {
            return Err("重複符號不能連用".to_owned());
        }
        Ok(Node::Repeat(Box::new(atom), low, high, greedy))
    }

    fn number(&mut self) -> Result<usize, String> {
        let mut value = 0usize;
        let start = self.at;
        while let Some(digit) = self.peek().and_then(|c| c.to_digit(10)) {
            value = value * 10 + digit as usize;
            if value > MAX_REPEAT {
                return Err("重複次數太大".to_owned());
            }
            self.at += 1;
        }
        if self.at == start {
            Err("少了重複次數".to_owned())
        } else {
            Ok(value)
        }
    }

    fn atom(&mut self) -> Result<Node, String> {
        let Some(c) = self.peek() else {
            return Err("樣式提早結束".to_owned());
        };
        self.at += 1;
        Ok(match c {
            '.' => Node::Any,
            '^' => Node::Start,
            '$' => Node::End,
            '(' => {
                let index = if self.eat('?') {
                    if !self.eat(':') {
                        return Err("不支援的分組".to_owned());
                    }
                    None
                } else {
                    self.groups += 1;
                    Some(self.groups)
                };
                let inner = self.either()?;
                if !self.eat(')') {
                    return Err("少了右括號".to_owned());
                }
                Node::Group(index, Box::new(inner))
            }
            '[' => self.class()?,
            '\\' => match self.escape()? {
                Item::Range('\u{8}', _) => Node::Boundary,
                Item::Range(a, _) => Node::Char(a),
                item => Node::Class(false, vec![item]),
            },
            '*' | '+' | '?' | '{' => return Err("重複符號前面沒有東西".to_owned()),
            c => Node::Char(c),
        })
    }

    /// `\b` 用退格字元代表，類別裡不允許。
    fn escape(&mut self) -> Result<Item, String> {
        let Some(c) = self.peek() else {
            return Err("反斜線後面沒有東西".to_owned());
        };
        self.at += 1;
        Ok(match c {
            'd' => Item::Digit,
            's' => Item::Space,
            'w' => Item::Word,
            'b' => Item::Range('\u{8}', '\u{8}'),
            'n' => Item::Range('\n', '\n'),
            'r' => Item::Range('\r', '\r'),
            't' => Item::Range('\t', '\t'),
            c if c.is_ascii_alphanumeric() => return Err(format!("不支援 \\{c}")),
            c => Item::Range(c, c),
        })
    }

    fn class(&mut self) -> Result<Node, String> {
        let negated = self.eat('^');
        let mut items: Vec<Item> = Vec::new();
        loop {
            let Some(c) = self.peek() else {
                return Err("少了右方括號".to_owned());
            };
            self.at += 1;
            if c == ']' && !items.is_empty() {
                return Ok(Node::Class(negated, items));
            }
            let item = if c == '\\' {
                self.escape()?
            } else {
                Item::Range(c, c)
            };
            let Item::Range(low, _) = item else {
                items.push(item);
                continue;
            };
            let next = self.chars.get(self.at + 1).copied();
            if self.peek() == Some('-') && next.is_some() && next != Some(']') {
                self.at += 2;
                let mut high = next.unwrap_or(low);
                if high == '\\' {
                    match self.escape()? {
                        Item::Range(c, _) => high = c,
                        _ => return Err("字元範圍不合法".to_owned()),
                    }
                }
                if high < low {
                    return Err("字元範圍不合法".to_owned());
                }
                items.push(Item::Range(low, high));
            } else {
                items.push(Item::Range(low, low));
            }
        }
    }
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn lower(c: char) -> char {
    c.to_ascii_lowercase()
}

fn in_class(items: &[Item], c: char, ignore_case: bool) -> bool {
    for item in items {
        let hit = match item {
            Item::Digit => c.is_ascii_digit(),
            Item::Space => c.is_whitespace(),
            Item::Word => is_word(c),
            Item::Range(low, high) => {
                let inside = |c: char| *low <= c && c <= *high;
                inside(c) || (ignore_case && (inside(lower(c)) || inside(c.to_ascii_uppercase())))
            }
        };
        if hit {
            return true;
        }
    }
    false
}

impl Regex {
    pub fn new(pattern: &str) -> Result<Regex, String> {
        let mut ignore_case = false;
        let mut dot_all = false;
        let mut body = pattern;
        if let Some(rest) = pattern.strip_prefix("(?")
            && let Some((flags, rest)) = rest.split_once(')')
            && !flags.is_empty()
            && flags.chars().all(|c| c == 'i' || c == 's')
        {
            ignore_case = flags.contains('i');
            dot_all = flags.contains('s');
            body = rest;
        }
        let mut parser = Parser {
            chars: body.chars().collect(),
            at: 0,
            groups: 0,
        };
        let node = parser.either().map_err(|e| format!("{e}：{pattern}"))?;
        if parser.at != parser.chars.len() {
            return Err(format!("多了右括號：{pattern}"));
        }
        let mut regex = Regex {
            steps: vec![Step::Save(0)],
            groups: parser.groups + 1,
            ignore_case,
            dot_all,
        };
        regex.compile(&node)?;
        regex.steps.push(Step::Save(1));
        regex.steps.push(Step::Match);
        Ok(regex)
    }

    fn push(&mut self, step: Step) -> Result<usize, String> {
        if self.steps.len() >= MAX_STEPS {
            return Err("樣式展開後太大".to_owned());
        }
        self.steps.push(step);
        Ok(self.steps.len() - 1)
    }

    fn compile(&mut self, node: &Node) -> Result<(), String> {
        match node {
            Node::Char(c) => {
                let c = if self.ignore_case { lower(*c) } else { *c };
                self.push(Step::Char(c))?;
            }
            Node::Any => {
                self.push(Step::Any)?;
            }
            Node::Class(negated, items) => {
                self.push(Step::Class(*negated, items.clone()))?;
            }
            Node::Start => {
                self.push(Step::Start)?;
            }
            Node::End => {
                self.push(Step::End)?;
            }
            Node::Boundary => {
                self.push(Step::Boundary)?;
            }
            Node::Group(None, inner) => self.compile(inner)?,
            Node::Group(Some(index), inner) => {
                self.push(Step::Save(index * 2))?;
                self.compile(inner)?;
                self.push(Step::Save(index * 2 + 1))?;
            }
            Node::Sequence(nodes) => {
                for node in nodes {
                    self.compile(node)?;
                }
            }
            Node::Either(branches) => {
                let mut exits: Vec<usize> = Vec::new();
                for (i, branch) in branches.iter().enumerate() {
                    if i + 1 == branches.len() {
                        self.compile(branch)?;
                        break;
                    }
                    let split = self.push(Step::Split(0, 0))?;
                    self.compile(branch)?;
                    exits.push(self.push(Step::Jump(0))?);
                    self.steps[split] = Step::Split(split + 1, self.steps.len());
                }
                let end = self.steps.len();
                for exit in exits {
                    self.steps[exit] = Step::Jump(end);
                }
            }
            Node::Repeat(inner, low, high, greedy) => {
                for _ in 0..*low {
                    self.compile(inner)?;
                }
                let order = |first: usize, second: usize| {
                    if *greedy {
                        Step::Split(first, second)
                    } else {
                        Step::Split(second, first)
                    }
                };
                match high {
                    None => {
                        let split = self.push(Step::Split(0, 0))?;
                        self.compile(inner)?;
                        self.push(Step::Jump(split))?;
                        self.steps[split] = order(split + 1, self.steps.len());
                    }
                    Some(high) => {
                        let mut splits: Vec<usize> = Vec::new();
                        for _ in *low..*high {
                            splits.push(self.push(Step::Split(0, 0))?);
                            self.compile(inner)?;
                        }
                        let end = self.steps.len();
                        for split in splits {
                            self.steps[split] = order(split + 1, end);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub fn is_match(&self, text: &str) -> bool {
        self.captures(text).is_some()
    }

    pub fn captures<'t>(&self, text: &'t str) -> Option<Captures<'t>> {
        self.captures_at(text, 0)
    }

    /// 換掉所有符合的片段；`with` 是原樣的文字，不展開 `$1`。
    pub fn replace_all(&self, text: &str, with: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut done = 0usize;
        for found in self.captures_all(text) {
            if let Some((start, end)) = found.span(0) {
                out.push_str(&text[done..start]);
                out.push_str(with);
                done = end;
            }
        }
        out.push_str(&text[done..]);
        out
    }

    /// 互不重疊的所有結果。
    pub fn captures_all<'t>(&self, text: &'t str) -> Vec<Captures<'t>> {
        let mut out: Vec<Captures<'t>> = Vec::new();
        let mut at = 0usize;
        while at <= text.len() {
            let Some(found) = self.captures_at(text, at) else {
                break;
            };
            let Some((start, end)) = found.span(0) else {
                break;
            };
            at = if end > start {
                end
            } else {
                next_boundary(text, end)
            };
            out.push(found);
        }
        out
    }

    fn captures_at<'t>(&self, text: &'t str, from: usize) -> Option<Captures<'t>> {
        let width = text.len() + 1 - from;
        // 走過又失敗的（指令、位置）不必再走，換起點也一樣，所以整次搜尋共用。
        let mut visited = vec![0u64; (self.steps.len() * width).div_ceil(64)];
        let mut start = from;
        while start <= text.len() {
            if let Some(slots) = self.run(text, from, start, width, &mut visited) {
                let mut spans: Vec<Option<(usize, usize)>> = Vec::new();
                for group in 0..self.groups {
                    spans.push(match (slots[group * 2], slots[group * 2 + 1]) {
                        (Some(start), Some(end)) => Some((start, end)),
                        _ => None,
                    });
                }
                return Some(Captures { text, spans });
            }
            start = next_boundary(text, start);
        }
        None
    }

    fn run(
        &self,
        text: &str,
        from: usize,
        start: usize,
        width: usize,
        visited: &mut [u64],
    ) -> Option<Vec<Option<usize>>> {
        let mut slots: Vec<Option<usize>> = vec![None; self.groups * 2];
        // 堆疊放「之後要試的分支」與「退回時要還原的 slot」。
        enum Task {
            Go(usize, usize),
            Restore(usize, Option<usize>),
        }
        let mut stack: Vec<Task> = vec![Task::Go(0, start)];
        while let Some(task) = stack.pop() {
            let (mut step, mut at) = match task {
                Task::Go(step, at) => (step, at),
                Task::Restore(slot, old) => {
                    slots[slot] = old;
                    continue;
                }
            };
            loop {
                let mark = step * width + (at - from);
                let bit = 1u64 << (mark % 64) as u32;
                if visited[mark / 64] & bit != 0 {
                    break;
                }
                visited[mark / 64] |= bit;
                let next = char_at(text, at);
                let advance = match &self.steps[step] {
                    Step::Match => return Some(slots),
                    Step::Jump(to) => {
                        step = *to;
                        continue;
                    }
                    Step::Split(first, second) => {
                        stack.push(Task::Go(*second, at));
                        step = *first;
                        continue;
                    }
                    Step::Save(slot) => {
                        stack.push(Task::Restore(*slot, slots[*slot]));
                        slots[*slot] = Some(at);
                        step += 1;
                        continue;
                    }
                    Step::Start => at == 0,
                    Step::End => at == text.len(),
                    Step::Boundary => {
                        let before = text[..at].chars().next_back().is_some_and(is_word);
                        before != next.is_some_and(is_word)
                    }
                    Step::Char(c) => match next {
                        Some(found) => {
                            let found = if self.ignore_case {
                                lower(found)
                            } else {
                                found
                            };
                            found == *c
                        }
                        None => false,
                    },
                    Step::Any => next.is_some_and(|c| self.dot_all || c != '\n'),
                    Step::Class(negated, items) => {
                        next.is_some_and(|c| in_class(items, c, self.ignore_case) != *negated)
                    }
                };
                if !advance {
                    break;
                }
                let consumes = matches!(
                    &self.steps[step],
                    Step::Char(_) | Step::Any | Step::Class(_, _)
                );
                if consumes {
                    at += next.map_or(0, |c| c.len_utf8());
                }
                step += 1;
            }
        }
        None
    }
}

fn char_at(text: &str, at: usize) -> Option<char> {
    let bytes = text.as_bytes();
    if at < bytes.len() && bytes[at] < 0x80 {
        return Some(bytes[at] as char);
    }
    text[at..].chars().next()
}

fn next_boundary(text: &str, at: usize) -> usize {
    at + char_at(text, at).map_or(1, |c| c.len_utf8())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn groups(pattern: &str, text: &str) -> Option<Vec<Option<String>>> {
        let regex = Regex::new(pattern).unwrap();
        let found = regex.captures(text)?;
        Some(
            (0..regex.groups)
                .map(|i| found.get(i).map(str::to_owned))
                .collect(),
        )
    }

    fn first(pattern: &str, text: &str) -> Option<String> {
        groups(pattern, text).and_then(|found| found[0].clone())
    }

    #[test]
    fn basics() {
        let some = |text: &str| Some(text.to_owned());
        assert_eq!(first("a+?b", "xaaab"), some("aaab"));
        assert_eq!(first("a{2}", "aaaa"), some("aa"));
        assert_eq!(first("a{2,}", "baaaa"), some("aaaa"));
        assert_eq!(first("a{1,2}?", "aaaa"), some("a"));
        assert_eq!(first("<.*?>", "<a><b>"), some("<a>"));
        assert_eq!(first("<.*>", "<a><b>"), some("<a><b>"));
        assert_eq!(first("a.b", "a\nb"), None);
        assert_eq!(first("(?s)a.b", "a\nb"), some("a\nb"));
        assert_eq!(first("(?i)AbC[x-z]", "aBcY"), some("aBcY"));
        assert_eq!(first("^b", "ab"), None);
        assert_eq!(first("a$", "aab"), None);
        assert_eq!(first(r"\bimg\b", "ximg img"), some("img"));
        assert_eq!(first(r"[^】]+】", "【中文】"), some("【中文】"));
        assert_eq!(first(r"[\w-]{3,}", "a b- key_1-z!"), some("key_1-z"));
        assert_eq!(first("ab|a|b", "ab"), some("ab"));
        assert_eq!(first("(?:ab|a)(?:c|bcd)", "abcd"), some("abc"));
        assert_eq!(first("", "abc"), some(""));
    }

    #[test]
    fn groups_reset_and_loops_end() {
        let text = |items: &[Option<&str>]| {
            Some(
                items
                    .iter()
                    .map(|item| item.map(str::to_owned))
                    .collect::<Vec<_>>(),
            )
        };
        assert_eq!(groups("(a)|(b)", "b"), text(&[Some("b"), None, Some("b")]));
        assert_eq!(first("(a*)*", "aab"), Some("aa".to_owned()));
        assert_eq!(
            groups(r"(\d+)/(\d+)", "x 12/34"),
            text(&[Some("12/34"), Some("12"), Some("34")])
        );
        let all = Regex::new(r"\d").unwrap();
        assert_eq!(all.captures_all("1a22").len(), 3);
        assert_eq!(Regex::new("").unwrap().captures_all("中a").len(), 3);
    }

    #[test]
    fn hostile_patterns_stay_linear() {
        let text = "a".repeat(5000);
        assert_eq!(first("(a|a)*b", &text), None);
        assert_eq!(first("(a*)*b", &text), None);
        assert_eq!(first("a*a*a*a*b", &text), None);
    }

    #[test]
    fn bad_patterns_are_errors() {
        for pattern in [
            "(", ")", "[", "a{", "a{2", "a{3,2}", "*", "a**", r"\", r"\q", "(?=a)", "[z-a]",
            "a{9999}",
        ] {
            assert!(Regex::new(pattern).is_err(), "{pattern}");
        }
    }
}
