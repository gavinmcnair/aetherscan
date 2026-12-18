//! A small JSON reader, for loading the files that the JSON exporter writes.

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(f64),
    Text(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            Json::Text(text) => Some(text),
            _ => None,
        }
    }
}

pub fn parse(text: &str) -> Result<Json, String> {
    let mut reader = Reader { chars: text.chars().collect(), at: 0 };
    let value = reader.value()?;
    reader.space();
    if reader.at < reader.chars.len() {
        return Err(reader.error("end of the file"));
    }
    Ok(value)
}

struct Reader {
    chars: Vec<char>,
    at: usize,
}

impl Reader {
    fn error(&self, expected: &str) -> String {
        format!("JSON: {expected} expected at character {}", self.at)
    }

    fn space(&mut self) {
        while self.chars.get(self.at).is_some_and(|c| c.is_whitespace()) {
            self.at += 1;
        }
    }

    fn next(&mut self) -> Option<char> {
        let c = self.chars.get(self.at).copied();
        self.at += 1;
        c
    }

    fn word(&mut self, word: &str, value: Json) -> Result<Json, String> {
        for expected in word.chars() {
            if self.next() != Some(expected) {
                return Err(self.error(word));
            }
        }
        Ok(value)
    }

    fn value(&mut self) -> Result<Json, String> {
        self.space();
        match self.chars.get(self.at) {
            Some('{') => {
                self.at += 1;
                let mut fields = Vec::new();
                self.space();
                if self.chars.get(self.at) == Some(&'}') {
                    self.at += 1;
                    return Ok(Json::Object(fields));
                }
                loop {
                    self.space();
                    let Json::Text(key) = self.value()? else { return Err(self.error("a name")) };
                    self.space();
                    if self.next() != Some(':') {
                        return Err(self.error(":"));
                    }
                    fields.push((key, self.value()?));
                    self.space();
                    match self.next() {
                        Some(',') => continue,
                        Some('}') => return Ok(Json::Object(fields)),
                        _ => return Err(self.error(", or }")),
                    }
                }
            }
            Some('[') => {
                self.at += 1;
                let mut items = Vec::new();
                self.space();
                if self.chars.get(self.at) == Some(&']') {
                    self.at += 1;
                    return Ok(Json::List(items));
                }
                loop {
                    items.push(self.value()?);
                    self.space();
                    match self.next() {
                        Some(',') => continue,
                        Some(']') => return Ok(Json::List(items)),
                        _ => return Err(self.error(", or ]")),
                    }
                }
            }
            Some('"') => {
                self.at += 1;
                let mut text = String::new();
                loop {
                    match self.next().ok_or_else(|| self.error("\""))? {
                        '"' => return Ok(Json::Text(text)),
                        '\\' => match self.next().ok_or_else(|| self.error("an escape"))? {
                            'n' => text.push('\n'),
                            't' => text.push('\t'),
                            'r' => text.push('\r'),
                            'b' => text.push('\u{8}'),
                            'f' => text.push('\u{c}'),
                            'u' => {
                                let hex: String = (0..4).filter_map(|_| self.next()).collect();
                                let mut code = u32::from_str_radix(&hex, 16).map_err(|_| self.error("4 hex digits"))?;
                                // a surrogate pair
                                if (0xd800..0xdc00).contains(&code) && self.chars.get(self.at..self.at + 2) == Some(&['\\', 'u']) {
                                    self.at += 2;
                                    let low: String = (0..4).filter_map(|_| self.next()).collect();
                                    let low = u32::from_str_radix(&low, 16).map_err(|_| self.error("4 hex digits"))?;
                                    code = 0x10000 + ((code - 0xd800) << 10) + (low.wrapping_sub(0xdc00) & 0x3ff);
                                }
                                text.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                            }
                            other => text.push(other),
                        },
                        c => text.push(c),
                    }
                }
            }
            Some('t') => self.word("true", Json::Bool(true)),
            Some('f') => self.word("false", Json::Bool(false)),
            Some('n') => self.word("null", Json::Null),
            Some(c) if *c == '-' || c.is_ascii_digit() => {
                let start = self.at;
                while self.chars.get(self.at).is_some_and(|c| c.is_ascii_digit() || "+-.eE".contains(*c)) {
                    self.at += 1;
                }
                let number: String = self.chars[start..self.at].iter().collect();
                number.parse().map(Json::Number).map_err(|_| self.error("a number"))
            }
            _ => Err(self.error("a value")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses() {
        let json = parse(r#" {"a": [1, -2.5e1, true, null], "b": "x\"y\u00e9\ud83d\ude00", "c": {}} "#).unwrap();
        assert_eq!(json.get("a"), Some(&Json::List(vec![Json::Number(1.0), Json::Number(-25.0), Json::Bool(true), Json::Null])));
        assert_eq!(json.get("b").and_then(Json::text), Some("x\"yé😀"));
        assert_eq!(json.get("c"), Some(&Json::Object(vec![])));
        assert!(parse("{\"a\": }").is_err());
        assert!(parse("[1, 2] x").is_err());
    }
}
