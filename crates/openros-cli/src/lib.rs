//! Interactive RouterOS-style console for OpenROS-Rust.
//!
//! Uses `rustyline` on interactive TTYs for:
//! - **Tab** auto-completion of menus, verbs, and global shortcuts
//! - **F1** / **`?`** inline help
//! - **Ctrl+X** Safe Mode toggle (`safe-mode take` / `safe-mode release`)
//! - Persistent command history & search (`Ctrl+R`)

use std::io::{self, BufRead, IsTerminal, Write};

use openros_engine::Engine;
use openros_model::MENUS;
use openros_sys::SystemBackend;
use rustyline::completion::{Completer, Pair};
use rustyline::error::ReadlineError;
use rustyline::highlight::Highlighter;
use rustyline::hint::Hinter;
use rustyline::validate::Validator;
use rustyline::{
    Cmd, ConditionalEventHandler, Context, Editor, Event, EventContext, EventHandler, Helper,
    KeyEvent, RepeatCount,
};

/// Compute RouterOS menu & verb completion candidates for a partial input line.
pub fn complete_line(line: &str) -> (usize, Vec<String>) {
    let start = line.rfind(char::is_whitespace).map(|i| i + 1).unwrap_or(0);
    let prefix = &line[start..];

    let mut candidates = Vec::new();
    if start == 0 {
        // Complete top-level slash menus and global commands
        let globals = ["/export", "/undo", "/redo", "safe-mode", "help", "quit"];
        for g in globals {
            if g.starts_with(prefix) {
                candidates.push(g.to_string());
            }
        }
        for m in MENUS {
            let full = format!("/{}", m.path);
            let spaced = format!("/{}", m.path.replace('/', " "));
            if full.starts_with(prefix) && !candidates.contains(&full) {
                candidates.push(full);
            } else if spaced.starts_with(prefix) && !candidates.contains(&spaced) {
                candidates.push(spaced);
            }
        }
    } else {
        // Complete verbs or sub-segments matching the prefix
        let head = line[..start]
            .trim()
            .trim_start_matches('/')
            .replace(' ', "/");
        if let Some(menu) = openros_model::find_menu(&head) {
            for verb in menu.verbs {
                if verb.starts_with(prefix) {
                    candidates.push((*verb).to_string());
                }
            }
        } else {
            for m in MENUS {
                if let Some(rest) = m.path.strip_prefix(&format!("{head}/")) {
                    let next = rest.split('/').next().unwrap_or(rest);
                    if next.starts_with(prefix) && !candidates.iter().any(|c| c == next) {
                        candidates.push(next.to_string());
                    }
                }
            }
        }
    }
    candidates.sort();
    (start, candidates)
}

struct RosHelper;

impl Completer for RosHelper {
    type Candidate = Pair;

    fn complete(
        &self,
        line: &str,
        pos: usize,
        _ctx: &Context<'_>,
    ) -> rustyline::Result<(usize, Vec<Pair>)> {
        let (start, items) = complete_line(&line[..pos]);
        let pairs = items
            .into_iter()
            .map(|s| Pair {
                display: s.clone(),
                replacement: s,
            })
            .collect();
        Ok((start, pairs))
    }
}

impl Hinter for RosHelper {
    type Hint = String;
}
impl Highlighter for RosHelper {}
impl Validator for RosHelper {}
impl Helper for RosHelper {}

struct SafeModeToggleHandler;
impl ConditionalEventHandler for SafeModeToggleHandler {
    fn handle(
        &self,
        _evt: &Event,
        _n: RepeatCount,
        _positive: bool,
        _ctx: &EventContext,
    ) -> Option<Cmd> {
        Some(Cmd::Replace(
            rustyline::Movement::WholeBuffer,
            Some("__TOGGLE_SAFE_MODE__".into()),
        ))
    }
}

struct InlineHelpHandler;
impl ConditionalEventHandler for InlineHelpHandler {
    fn handle(
        &self,
        _evt: &Event,
        _n: RepeatCount,
        _positive: bool,
        _ctx: &EventContext,
    ) -> Option<Cmd> {
        Some(Cmd::Replace(
            rustyline::Movement::WholeBuffer,
            Some("?".into()),
        ))
    }
}

pub fn run_interactive<B: SystemBackend>(engine: &mut Engine<B>, user: &str) -> io::Result<()> {
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        return run_interactive_io(engine, user, stdin.lock(), io::stdout());
    }

    let mut stdout = io::stdout();
    writeln!(
        stdout,
        "OpenROS-Rust {} (Linux 7.3 LTS target)",
        env!("CARGO_PKG_VERSION")
    )?;
    writeln!(
        stdout,
        "Backend: {} | Tab: complete, F1/?: help, Ctrl+X: Safe Mode, 'quit': exit.\n",
        engine.backend().backend_name()
    )?;

    let mut rl = Editor::new().map_err(io::Error::other)?;
    rl.set_helper(Some(RosHelper));
    rl.bind_sequence(
        KeyEvent::ctrl('x'),
        EventHandler::Conditional(Box::new(SafeModeToggleHandler)),
    );
    rl.bind_sequence(
        KeyEvent(rustyline::KeyCode::F(1), rustyline::Modifiers::NONE),
        EventHandler::Conditional(Box::new(InlineHelpHandler)),
    );

    loop {
        let prompt = engine.prompt(user);
        match rl.readline(&prompt) {
            Ok(line) => {
                let trimmed = line.trim();
                if trimmed == "quit" || trimmed == "exit" {
                    break;
                }
                if trimmed == "__TOGGLE_SAFE_MODE__" {
                    let cmd = if engine.safe_mode_active() {
                        "safe-mode release"
                    } else {
                        "safe-mode take"
                    };
                    match engine.execute(cmd, user) {
                        Ok(out) => write!(stdout, "{}", out.text)?,
                        Err(err) => writeln!(stdout, "error: {err}")?,
                    }
                    continue;
                }
                if !trimmed.is_empty() {
                    let _ = rl.add_history_entry(trimmed);
                }
                match engine.execute(trimmed, user) {
                    Ok(out) => {
                        if !out.text.is_empty() {
                            write!(stdout, "{}", out.text)?;
                        }
                    }
                    Err(err) => writeln!(stdout, "error: {err}")?,
                }
            }
            Err(ReadlineError::Interrupted) => {
                writeln!(stdout, "^C")?;
            }
            Err(ReadlineError::Eof) => {
                writeln!(stdout)?;
                break;
            }
            Err(err) => return Err(io::Error::other(err)),
        }
    }
    Ok(())
}

pub fn run_interactive_io<B: SystemBackend, R: BufRead, W: Write>(
    engine: &mut Engine<B>,
    user: &str,
    mut reader: R,
    mut writer: W,
) -> io::Result<()> {
    writeln!(
        writer,
        "OpenROS-Rust {} (Linux 7.3 LTS target)",
        env!("CARGO_PKG_VERSION")
    )?;
    writeln!(
        writer,
        "Backend: {} | Type '?' for help, 'quit' to exit.\n",
        engine.backend().backend_name()
    )?;

    let mut line = String::new();
    loop {
        write!(writer, "{}", engine.prompt(user))?;
        writer.flush()?;

        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            writeln!(writer)?;
            break;
        }
        let trimmed = line.trim();
        if trimmed == "quit" || trimmed == "exit" {
            break;
        }
        match engine.execute(trimmed, user) {
            Ok(out) => {
                if !out.text.is_empty() {
                    write!(writer, "{}", out.text)?;
                }
            }
            Err(err) => {
                writeln!(writer, "error: {err}")?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openros_sys::MockBackend;
    use std::io::Cursor;

    #[test]
    fn interactive_session_runs_commands_and_exits() {
        let mut engine = Engine::new(MockBackend::new());
        let script = "/sys id set name=edge1\n/sys id pr\nbadcmd\nquit\n";
        let mut out = Vec::new();
        run_interactive_io(&mut engine, "admin", Cursor::new(script), &mut out).unwrap();

        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("OpenROS-Rust"));
        assert!(rendered.contains("[admin@edge1] > "));
        assert!(rendered.contains("name: edge1"));
        assert!(rendered.contains("error: bad command name 'badcmd'"));
    }

    #[test]
    fn tab_completion_suggests_menus_and_verbs() {
        let (start, menus) = complete_line("/ip/fi");
        assert_eq!(start, 0);
        assert!(menus.contains(&"/ip/firewall/filter".to_string()));
        assert!(menus.contains(&"/ip/firewall/nat".to_string()));

        let (vstart, verbs) = complete_line("/ip/address a");
        assert_eq!(vstart, 12);
        assert_eq!(verbs, vec!["add".to_string()]);
    }
}
