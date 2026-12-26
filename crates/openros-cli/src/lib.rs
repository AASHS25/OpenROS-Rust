//! Interactive RouterOS-style console for OpenROS-Rust.

use std::io::{self, BufRead, Write};

use openros_engine::Engine;
use openros_sys::SystemBackend;

pub fn run_interactive<B: SystemBackend>(engine: &mut Engine<B>, user: &str) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    run_interactive_io(engine, user, stdin.lock(), stdout)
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
}
