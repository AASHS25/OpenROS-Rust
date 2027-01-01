//! RouterOS-style pager for the interactive console.
//!
//! Long command output (for example `/ip route print` on a full BGP table) stops after one
//! screenful and shows `-- [Q quit|D dump|up|down]` instead of flooding the terminal:
//!
//! | Key                     | Action                        |
//! |-------------------------|-------------------------------|
//! | `Space`, `PgDn`         | next page                     |
//! | `Enter`, `Down`         | next line                     |
//! | `Up`                    | previous line                 |
//! | `PgUp`, `b`             | previous page                 |
//! | `D`                     | dump the rest without paging  |
//! | `Q`, `Esc`, `Ctrl+C`    | stop                          |
//!
//! The pager logic is independent of the terminal so it can be tested with scripted keys.
//! `RawKeys` (Unix only) switches the TTY to unbuffered, no-echo input to read single keys.

use std::io::{self, Write};

/// Prompt shown on the last terminal row while paging.
pub const PAGER_PROMPT: &str = "-- [Q quit|D dump|up|down]";

const CLEAR_LINE: &str = "\r\x1b[K";

/// A key understood by the pager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagerKey {
    NextPage,
    NextLine,
    PrevLine,
    PrevPage,
    Quit,
    Dump,
    Ignore,
}

/// Map the raw bytes of one key press to a [`PagerKey`].
pub fn parse_key(bytes: &[u8]) -> PagerKey {
    match bytes {
        b" " | b"f" | b"F" | b"\x1b[6~" => PagerKey::NextPage,
        b"\r" | b"\n" | b"\x1b[B" | b"\x1bOB" => PagerKey::NextLine,
        b"\x1b[A" | b"\x1bOA" => PagerKey::PrevLine,
        b"b" | b"B" | b"\x1b[5~" => PagerKey::PrevPage,
        b"d" | b"D" => PagerKey::Dump,
        b"q" | b"Q" | b"\x03" | b"\x04" | b"\x1b" => PagerKey::Quit,
        _ => PagerKey::Ignore,
    }
}

/// Number of terminal rows `line` occupies at `cols` columns (ANSI escapes take no width).
pub fn visual_rows(line: &str, cols: usize) -> usize {
    let mut width = 0usize;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // Skip a CSI sequence: ESC [ ... final byte in @..~
            if chars.peek() == Some(&'[') {
                chars.next();
                for n in chars.by_ref() {
                    if ('@'..='~').contains(&n) {
                        break;
                    }
                }
            }
        } else {
            width += 1;
        }
    }
    if cols == 0 {
        return 1;
    }
    width.div_ceil(cols).max(1)
}

/// Exclusive end of the largest window starting at `top` that fits in `height` rows
/// (always at least one line).
fn fit_from(rows: &[usize], top: usize, height: usize) -> usize {
    let mut used = 0;
    let mut end = top;
    while end < rows.len() {
        if used + rows[end] > height && end > top {
            break;
        }
        used += rows[end];
        end += 1;
    }
    end
}

/// Smallest top such that the window `[top, end)` fits in `height` rows.
fn fit_back(rows: &[usize], end: usize, height: usize) -> usize {
    let mut used = 0;
    let mut top = end;
    while top > 0 {
        let next = used + rows[top - 1];
        if next > height && top < end {
            break;
        }
        used = next;
        top -= 1;
    }
    top
}

fn rows_in(rows: &[usize], top: usize, end: usize) -> usize {
    rows[top..end].iter().sum()
}

/// Write `text`, pausing with [`PAGER_PROMPT`] whenever it would scroll past one screen.
///
/// `screen_rows` and `cols` are the terminal size, and `next_key` blocks for one key press.
/// Output that fits on one screen is written unchanged, and the pager ends by itself once the
/// last line has been shown.
pub fn page_output<W: Write>(
    w: &mut W,
    text: &str,
    screen_rows: usize,
    cols: usize,
    next_key: &mut dyn FnMut() -> io::Result<PagerKey>,
) -> io::Result<()> {
    let lines: Vec<&str> = text.lines().collect();
    let height = screen_rows.saturating_sub(1).max(1);
    let rows: Vec<usize> = lines.iter().map(|l| visual_rows(l, cols)).collect();
    if rows.iter().sum::<usize>() <= height {
        return write!(w, "{text}");
    }

    let print = |w: &mut W, from: usize, to: usize| -> io::Result<()> {
        for l in &lines[from..to] {
            writeln!(w, "{l}")?;
        }
        Ok(())
    };

    let len = lines.len();
    let mut top = 0;
    let mut end = fit_from(&rows, 0, height);
    let mut printed = end;
    print(w, 0, end)?;

    loop {
        if end >= len && printed >= len {
            // Last line is on screen: leave the pager, like RouterOS.
            break;
        }
        write!(w, "{PAGER_PROMPT}")?;
        w.flush()?;
        let key = next_key()?;
        write!(w, "{CLEAR_LINE}")?;

        let new_top = match key {
            PagerKey::Quit => break,
            PagerKey::Dump => {
                print(w, printed, len)?;
                break;
            }
            PagerKey::Ignore => top,
            PagerKey::NextLine => (top + 1).min(len.saturating_sub(1)),
            PagerKey::NextPage => end.min(len.saturating_sub(1)),
            PagerKey::PrevLine => top.saturating_sub(1),
            PagerKey::PrevPage => fit_back(&rows, top.max(1), height).min(top.saturating_sub(1)),
        };
        if new_top == top {
            continue;
        }
        let new_end = fit_from(&rows, new_top, height);
        if new_end > printed && end == printed {
            // Scrolling forward at the bottom: just append the new lines.
            print(w, printed, new_end)?;
            printed = new_end;
        } else {
            // Scrolled back (or forward inside already printed lines): repaint the window.
            let up = rows_in(&rows, top, end);
            write!(w, "\x1b[{up}A\r")?;
            for l in &lines[new_top..new_end] {
                writeln!(w, "\x1b[K{l}")?;
            }
            write!(w, "\x1b[J")?;
            printed = printed.max(new_end);
        }
        top = new_top;
        end = new_end;
    }
    w.flush()
}

/// Unbuffered, no-echo keyboard input for the pager. Restores the terminal on drop.
#[cfg(unix)]
pub struct RawKeys {
    saved: nix::sys::termios::Termios,
}

#[cfg(unix)]
impl RawKeys {
    /// Switch stdin to single-key mode; `None` if stdin is not a terminal.
    pub fn enter() -> Option<Self> {
        use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
        let stdin = io::stdin();
        let saved = tcgetattr(&stdin).ok()?;
        let mut raw = saved.clone();
        raw.local_flags
            .remove(LocalFlags::ICANON | LocalFlags::ECHO | LocalFlags::ISIG | LocalFlags::IEXTEN);
        raw.control_chars[nix::sys::termios::SpecialCharacterIndices::VMIN as usize] = 1;
        raw.control_chars[nix::sys::termios::SpecialCharacterIndices::VTIME as usize] = 0;
        tcsetattr(&stdin, SetArg::TCSANOW, &raw).ok()?;
        Some(Self { saved })
    }

    /// Block until one key press is available and classify it.
    pub fn read_key(&mut self) -> io::Result<PagerKey> {
        use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
        use nix::unistd::read;
        use std::os::fd::{AsFd, AsRawFd};
        let stdin = io::stdin();
        let fd = stdin.as_raw_fd();
        let mut buf = [0u8; 8];
        let n = read(fd, &mut buf[..1]).map_err(io::Error::from)?;
        if n == 0 {
            return Ok(PagerKey::Quit); // EOF: the SSH session went away
        }
        let mut len = 1;
        if buf[0] == 0x1b {
            // Arrow and page keys arrive as ESC [ ... in quick succession.
            while len < buf.len() {
                let mut fds = [PollFd::new(stdin.as_fd(), PollFlags::POLLIN)];
                if poll(&mut fds, PollTimeout::from(25u16)).unwrap_or(0) == 0 {
                    break;
                }
                let got = read(fd, &mut buf[len..len + 1]).map_err(io::Error::from)?;
                if got == 0 {
                    break;
                }
                len += 1;
                if len >= 3 && (buf[len - 1] == b'~' || buf[len - 1].is_ascii_alphabetic()) {
                    break;
                }
            }
        }
        Ok(parse_key(&buf[..len]))
    }
}

#[cfg(unix)]
impl Drop for RawKeys {
    fn drop(&mut self) {
        use nix::sys::termios::{SetArg, tcsetattr};
        let _ = tcsetattr(io::stdin(), SetArg::TCSANOW, &self.saved);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(n: usize) -> String {
        (1..=n).map(|i| format!("line{i:03}\n")).collect()
    }

    /// Run the pager on `text` with scripted `keys`; returns what was written.
    fn run(text: &str, screen_rows: usize, cols: usize, keys: &[PagerKey]) -> String {
        let mut out = Vec::new();
        let mut it = keys.iter().copied();
        let mut next = || Ok(it.next().unwrap_or(PagerKey::Quit));
        page_output(&mut out, text, screen_rows, cols, &mut next).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn short_output_is_written_unchanged() {
        let t = lines(5);
        assert_eq!(run(&t, 24, 80, &[]), t);
    }

    #[test]
    fn long_output_stops_after_one_screen() {
        let out = run(&lines(100), 10, 80, &[PagerKey::Quit]);
        assert!(out.contains("line009"));
        assert!(!out.contains("line010"), "{out}");
        assert!(out.contains(PAGER_PROMPT));
    }

    #[test]
    fn space_shows_next_page_and_enter_next_line() {
        let out = run(&lines(100), 10, 80, &[PagerKey::NextPage, PagerKey::Quit]);
        assert!(out.contains("line018"));
        assert!(!out.contains("line019"), "{out}");
        let out = run(&lines(100), 10, 80, &[PagerKey::NextLine, PagerKey::Quit]);
        assert!(out.contains("line010"));
        assert!(!out.contains("line011"), "{out}");
    }

    #[test]
    fn dump_prints_everything_without_more_prompts() {
        let out = run(&lines(100), 10, 80, &[PagerKey::Dump]);
        assert!(out.contains("line100"));
        assert_eq!(out.matches(PAGER_PROMPT).count(), 1);
    }

    #[test]
    fn quit_discards_the_rest() {
        let out = run(&lines(100), 10, 80, &[PagerKey::Quit]);
        assert!(!out.contains("line100"));
    }

    #[test]
    fn paging_to_the_end_leaves_the_pager_by_itself() {
        // 25 lines, 9-row window: three pages, no further prompt after the last line.
        let keys = [PagerKey::NextPage; 10];
        let out = run(&lines(25), 10, 80, &keys);
        assert!(out.contains("line025"));
        assert_eq!(out.matches(PAGER_PROMPT).count(), 2, "{out}");
    }

    #[test]
    fn up_repaints_the_previous_window() {
        let out = run(
            &lines(100),
            10,
            80,
            &[PagerKey::NextPage, PagerKey::PrevLine, PagerKey::Quit],
        );
        // The repaint moves the cursor up over the 9-row window and redraws line 009 first.
        assert!(out.contains("\x1b[9A\r"), "{out:?}");
        assert!(out.contains("\x1b[Kline009\n"), "{out:?}");
    }

    #[test]
    fn wrapped_lines_count_every_terminal_row() {
        assert_eq!(visual_rows("short", 80), 1);
        assert_eq!(visual_rows(&"x".repeat(161), 80), 3);
        assert_eq!(visual_rows("\x1b[1;31mred\x1b[0m", 80), 1);
        assert_eq!(
            visual_rows(&format!("\x1b[32m{}\x1b[0m", "y".repeat(80)), 80),
            1
        );
    }

    #[test]
    fn keys_are_recognised() {
        assert_eq!(parse_key(b" "), PagerKey::NextPage);
        assert_eq!(parse_key(b"\r"), PagerKey::NextLine);
        assert_eq!(parse_key(b"\x1b[B"), PagerKey::NextLine);
        assert_eq!(parse_key(b"\x1b[A"), PagerKey::PrevLine);
        assert_eq!(parse_key(b"\x1b[5~"), PagerKey::PrevPage);
        assert_eq!(parse_key(b"D"), PagerKey::Dump);
        assert_eq!(parse_key(b"q"), PagerKey::Quit);
        assert_eq!(parse_key(b"\x03"), PagerKey::Quit);
        assert_eq!(parse_key(b"x"), PagerKey::Ignore);
    }
}
