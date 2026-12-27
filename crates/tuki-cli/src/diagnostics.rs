//! Terminal presentation stays separate from runtime messages and metadata.
use std::io::{self, IsTerminal};

pub fn colors() -> bool {
    if let Ok(force) = std::env::var("FORCE_COLOR") {
        return matches!(force.as_str(), "" | "1" | "true" | "2" | "3");
    }
    let set = |name| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    io::stderr().is_terminal()
        && !set("NO_COLOR")
        && !set("NODE_DISABLE_COLORS")
        && std::env::var("TERM").as_deref() != Ok("dumb")
}

pub fn paint(text: &str, color: &str) -> String {
    if colors() {
        format!("\x1b[{color}m{text}\x1b[0m")
    } else {
        text.to_owned()
    }
}

pub fn metadata(text: &str) -> String {
    escape(text, false)
}

pub fn is_format_control(character: char) -> bool {
    matches!(character,
        '\u{00ad}' | '\u{061c}' | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206f}' | '\u{feff}'
    )
}

fn escape(text: &str, multiline: bool) -> String {
    let mut escaped = String::new();
    for character in text.chars() {
        if (character.is_control() && !(multiline && matches!(character, '\n' | '\t')))
            || is_format_control(character)
        {
            escaped.extend(character.escape_unicode());
        } else {
            escaped.push(character);
        }
    }
    escaped
}

pub fn error(message: impl std::fmt::Display) {
    let output = escape(&message.to_string(), true);
    eprintln!("{} {output}", paint("error:", "31;1"));
}

pub fn warning(message: &str) {
    eprintln!("{} {}", paint("Warning:", "33;1"), metadata(message));
}

pub fn runtime_warning(message: &str) -> String {
    paint(&escape(message, true), "33")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_metadata_cannot_inject_controls_or_change_text_direction() {
        assert_eq!(
            metadata("file\n\x1b[31m\u{202e}path"),
            "file\\u{a}\\u{1b}[31m\\u{202e}path"
        );
        assert_eq!(metadata("normal/path.ts"), "normal/path.ts");
    }
}
