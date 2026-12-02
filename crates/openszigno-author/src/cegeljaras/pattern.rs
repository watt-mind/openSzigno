//! The subset of XSD regular expressions the attachment-role patterns use.
//!
//! An XSD `pattern` is implicitly anchored at both ends. The role patterns use
//! only literal characters, `.` (any character but a line break), `.*`,
//! parenthesised groups, a `?` after a group, and a backslash escape of a
//! single character. Anything else is reported as unsupported rather than
//! guessed at, and a unit test asserts every published pattern parses.
//!
//! Matching tracks the set of input positions each step can end at, so it is
//! linear in the pattern times the title, with no backtracking.

use std::collections::BTreeSet;

#[derive(Debug, PartialEq, Eq)]
enum Node {
    Literal(char),
    Any,
    AnyRun,
    Group { nodes: Vec<Self>, optional: bool },
}

/// A construct the parser does not implement.
#[derive(Debug, PartialEq, Eq)]
pub struct Unsupported;

fn parse_sequence(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    nested: bool,
) -> Result<Vec<Node>, Unsupported> {
    let mut nodes = Vec::new();
    while let Some(character) = chars.next() {
        let node = match character {
            '(' => {
                let inner = parse_sequence(chars, true)?;
                let optional = chars.next_if_eq(&'?').is_some();
                Node::Group {
                    nodes: inner,
                    optional,
                }
            }
            ')' if nested => return Ok(nodes),
            '\\' => Node::Literal(chars.next().ok_or(Unsupported)?),
            '.' if chars.next_if_eq(&'*').is_some() => Node::AnyRun,
            '.' => Node::Any,
            ')' | '[' | ']' | '{' | '}' | '|' | '*' | '+' | '?' | '^' | '$' => {
                return Err(Unsupported);
            }
            other => Node::Literal(other),
        };
        nodes.push(node);
    }
    if nested {
        // A group that was never closed.
        return Err(Unsupported);
    }
    Ok(nodes)
}

fn parse(pattern: &str) -> Result<Vec<Node>, Unsupported> {
    parse_sequence(&mut pattern.chars().peekable(), false)
}

fn is_line_break(character: char) -> bool {
    matches!(character, '\n' | '\r')
}

fn advance(nodes: &[Node], input: &[char], mut positions: BTreeSet<usize>) -> BTreeSet<usize> {
    for node in nodes {
        if positions.is_empty() {
            break;
        }
        positions = match node {
            Node::Literal(expected) => positions
                .into_iter()
                .filter(|&at| input.get(at) == Some(expected))
                .map(|at| at + 1)
                .collect(),
            Node::Any => positions
                .into_iter()
                .filter(|&at| input.get(at).is_some_and(|c| !is_line_break(*c)))
                .map(|at| at + 1)
                .collect(),
            Node::AnyRun => {
                let mut reached = BTreeSet::new();
                for start in positions {
                    reached.insert(start);
                    let mut at = start;
                    while input.get(at).is_some_and(|c| !is_line_break(*c)) {
                        at += 1;
                        reached.insert(at);
                    }
                }
                reached
            }
            Node::Group { nodes, optional } => {
                let mut reached = advance(nodes, input, positions.clone());
                if *optional {
                    reached.extend(positions);
                }
                reached
            }
        };
    }
    positions
}

/// Whether `pattern` matches the whole of `input`.
pub fn matches(pattern: &str, input: &str) -> Result<bool, Unsupported> {
    let nodes = parse(pattern)?;
    let input: Vec<char> = input.chars().collect();
    Ok(advance(&nodes, &input, BTreeSet::from([0])).contains(&input.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_literal_pattern_matches_only_itself() {
        assert_eq!(matches("A létesítő okirat", "A létesítő okirat"), Ok(true));
        assert_eq!(
            matches("A létesítő okirat", "A létesítő okirat."),
            Ok(false)
        );
        assert_eq!(matches("A létesítő okirat", "A létesítő"), Ok(false));
    }

    #[test]
    fn parentheses_group_and_are_not_literal() {
        let pattern = "A közgyűlés jegyzőkönyve (kivonata)";
        assert_eq!(
            matches(pattern, "A közgyűlés jegyzőkönyve kivonata"),
            Ok(true)
        );
        assert_eq!(
            matches(pattern, "A közgyűlés jegyzőkönyve (kivonata)"),
            Ok(false)
        );
        assert_eq!(matches(r"b\) pontja", "b) pontja"), Ok(true));
    }

    #[test]
    fn an_optional_group_with_a_run_accepts_any_suffix() {
        let pattern = "Hiteles cégaláírási nyilatkozat( - .*)?";
        assert_eq!(
            matches(pattern, "Hiteles cégaláírási nyilatkozat"),
            Ok(true)
        );
        assert_eq!(
            matches(pattern, "Hiteles cégaláírási nyilatkozat - Minta Ügyvezető"),
            Ok(true)
        );
        assert_eq!(
            matches(pattern, "Hiteles cégaláírási nyilatkozat Minta"),
            Ok(false)
        );
        assert_eq!(
            matches(pattern, "Hiteles cégaláírási nyilatkozat - a\nb"),
            Ok(false)
        );
    }

    #[test]
    fn a_dot_matches_one_character() {
        assert_eq!(matches("19/C. §", "19/C. §"), Ok(true));
        assert_eq!(matches("19/C. §", "19/Cx §"), Ok(true));
        assert_eq!(matches("19/C. §", "19/C §"), Ok(false));
    }

    #[test]
    fn an_unsupported_construct_is_reported() {
        for pattern in ["a|b", "[a]", "a+", "a{2}", "(a", "a)", "x\\", "^a"] {
            assert_eq!(matches(pattern, "a"), Err(Unsupported), "{pattern}");
        }
    }
}
