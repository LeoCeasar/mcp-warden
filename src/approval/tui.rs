use async_trait::async_trait;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use mcp_warden_core::approval::{
    ApprovalDecision, ApprovalRequest, ApprovalTransport, sanitise_for_prompt,
};
use mcp_warden_core::error::{Result, WardenError};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use std::io::IsTerminal;
use std::time::{Duration, Instant};

/// Full-screen ratatui approval dialog. Renders to **stderr** (alternate
/// screen + raw mode) so it never collides with the MCP JSON-RPC channel
/// on stdout. Only usable when `mcp-warden mcp` runs in a terminal you can
/// see: an MCP client captures stderr, so it is a fallback only when stderr
/// is a terminal. Confirmations require Linux system opt-in and an
/// explicit TUI selection. Terminal access is not identity verification.
pub struct TuiApproval {
    default_timeout: Duration,
    confirmation: bool,
}

/// The most characters of the summary the TUI shows; a longer call is
/// refused before it is asked (`ApprovalTransport::max_summary_chars`).
const MAX_SUMMARY_CHARS: usize = 480;

impl TuiApproval {
    pub fn from_stderr() -> Self {
        Self {
            default_timeout: Duration::from_secs(60),
            confirmation: false,
        }
    }

    pub(crate) fn confirmation() -> Self {
        Self {
            confirmation: true,
            ..Self::from_stderr()
        }
    }
}

impl Default for TuiApproval {
    fn default() -> Self {
        Self::from_stderr()
    }
}

#[async_trait]
impl ApprovalTransport for TuiApproval {
    async fn request(&self, req: ApprovalRequest) -> Result<ApprovalDecision> {
        let confirmation = self.confirmation;
        if confirmation && !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
            return Err(WardenError::Validation(
                "TUI confirmation requires interactive stdin and stderr (use docker exec -it)"
                    .into(),
            ));
        }
        let timeout = if req.timeout.is_zero() {
            self.default_timeout
        } else {
            req.timeout
        };
        let preset = sanitise_for_prompt(&req.preset, 64);
        let action = sanitise_for_prompt(&req.action, 32);
        let summary = sanitise_for_prompt(&req.summary, MAX_SUMMARY_CHARS);
        let window = if confirmation {
            None
        } else {
            super::window_button(&req)
        };

        tokio::task::spawn_blocking(move || -> Result<ApprovalDecision> {
            run_dialog(preset, action, summary, timeout, window, confirmation)
        })
        .await
        .map_err(|e| WardenError::Executor(e.to_string()))?
    }

    fn max_summary_chars(&self) -> usize {
        MAX_SUMMARY_CHARS
    }
}

struct RestoreTerminal;

impl Drop for RestoreTerminal {
    fn drop(&mut self) {
        let _ = execute!(
            std::io::stderr(),
            crossterm::cursor::Show,
            LeaveAlternateScreen
        );
        let _ = disable_raw_mode();
    }
}

fn run_dialog(
    preset: String,
    action: String,
    summary: String,
    timeout: Duration,
    window: Option<String>,
    confirmation: bool,
) -> Result<ApprovalDecision> {
    enable_raw_mode().map_err(WardenError::Io)?;
    let _restore = RestoreTerminal;
    let mut stderr = std::io::stderr();
    execute!(stderr, EnterAlternateScreen).map_err(WardenError::Io)?;
    let backend = CrosstermBackend::new(std::io::stderr());
    let mut terminal = Terminal::new(backend).map_err(WardenError::Io)?;

    let started = Instant::now();
    loop {
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            return Ok(ApprovalDecision::Timeout);
        }
        let remaining = timeout.saturating_sub(elapsed);

        let mut visible = false;
        terminal
            .draw(|f| {
                visible = draw(
                    f,
                    &preset,
                    &action,
                    &summary,
                    remaining,
                    window.as_deref(),
                    confirmation,
                )
            })
            .map_err(WardenError::Io)?;

        // Poll briefly so the countdown refreshes.
        if event::poll(remaining.min(Duration::from_millis(200))).map_err(WardenError::Io)?
            && let Event::Key(key) = event::read().map_err(WardenError::Io)?
            && let Some(decision) = key_decision(key, confirmation, visible, window.is_some())
        {
            return Ok(if started.elapsed() >= timeout {
                ApprovalDecision::Timeout
            } else {
                decision
            });
        }
    }
}

fn key_decision(
    key: KeyEvent,
    confirmation: bool,
    visible: bool,
    window: bool,
) -> Option<ApprovalDecision> {
    if key.kind != KeyEventKind::Press {
        return None;
    }
    match key.code {
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            Some(ApprovalDecision::Denied)
        }
        KeyCode::Char('d' | 'D' | 'n' | 'N') | KeyCode::Esc => Some(ApprovalDecision::Denied),
        _ if confirmation && (!visible || !(key.modifiers - KeyModifiers::SHIFT).is_empty()) => {
            None
        }
        KeyCode::Char('a' | 'A' | 'y' | 'Y') => Some(ApprovalDecision::Approved),
        KeyCode::Enter if !confirmation => Some(ApprovalDecision::Approved),
        KeyCode::Char('w' | 'W') if window && !confirmation => {
            Some(ApprovalDecision::ApprovedForWindow)
        }
        _ => None,
    }
}

/// The window choice's hint line: `[ W ] Approve for 10 min: every …`.
fn format_window_label(window: &str) -> String {
    format!("[ W ] {window}")
}

fn draw(
    f: &mut ratatui::Frame<'_>,
    preset: &str,
    action: &str,
    summary: &str,
    remaining: Duration,
    window: Option<&str>,
    confirmation: bool,
) -> bool {
    let area = f.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // header
            Constraint::Length(3), // action line
            Constraint::Min(3),    // summary
            Constraint::Length(3), // countdown
            // hints, plus a line for the window choice
            Constraint::Length(if window.is_some() { 4 } else { 3 }),
        ])
        .split(area);

    let header = Paragraph::new(if confirmation {
        "mcp-warden — CONFIRM CHANGE"
    } else {
        "mcp-warden — approval requested"
    })
    .style(
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
    )
    .alignment(Alignment::Center)
    .block(Block::default().borders(Borders::ALL));
    f.render_widget(header, chunks[0]);

    let action_text = Line::from(vec![
        Span::styled(
            action.to_string(),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  →  "),
        Span::styled(
            preset.to_string(),
            Style::default()
                .fg(Color::Magenta)
                .add_modifier(Modifier::BOLD),
        ),
    ]);
    let action_width = action_text.width();
    let action_line = Paragraph::new(action_text)
        .alignment(Alignment::Center)
        .block(Block::default().borders(Borders::ALL).title("action"));
    f.render_widget(action_line, chunks[1]);

    let summary_w = Paragraph::new(summary.to_string())
        .wrap(Wrap {
            trim: !confirmation,
        })
        .block(Block::default().borders(Borders::ALL).title("request"));
    if confirmation
        && (area.width < 44
            || area.height < 15
            || action_width + 2 > usize::from(chunks[1].width)
            || summary_w.line_count(chunks[2].width) > usize::from(chunks[2].height))
    {
        f.render_widget(
            Paragraph::new("Resize terminal to see full request. Esc cancels.")
                .wrap(Wrap { trim: true })
                .style(Style::default().fg(Color::Red)),
            chunks[2],
        );
        return false;
    }
    f.render_widget(summary_w, chunks[2]);

    let secs = remaining.as_secs();
    let countdown_color = if secs > 10 { Color::Gray } else { Color::Red };
    let countdown = Paragraph::new(format!("Auto-deny in {secs}s"))
        .style(Style::default().fg(countdown_color))
        .alignment(Alignment::Center)
        .block(Block::default().borders(Borders::ALL));
    f.render_widget(countdown, chunks[3]);

    let hints_text = match window {
        _ if confirmation => "[A/Y] Confirm     [D/N/Esc] Deny".to_string(),
        Some(window) => format!(
            "[ A ] / [ Enter ] Approve once     [ D ] / [ Esc ] Deny\n{}",
            format_window_label(window)
        ),
        None => "[ A ] / [ Y ] / [ Enter ] Approve     [ D ] / [ N ] / [ Esc ] Deny".to_string(),
    };
    let hints = Paragraph::new(hints_text)
        .style(Style::default().fg(Color::DarkGray))
        .alignment(Alignment::Center)
        .block(Block::default().borders(Borders::ALL));
    f.render_widget(hints, chunks[4]);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmation_requires_visible_request_and_explicit_key() {
        let press = |code, visible| key_decision(KeyEvent::from(code), true, visible, true);
        for code in [KeyCode::Char('a'), KeyCode::Char('Y')] {
            assert_eq!(press(code, true), Some(ApprovalDecision::Approved));
            assert_eq!(press(code, false), None);
        }
        for code in [KeyCode::Esc, KeyCode::Char('d'), KeyCode::Char('N')] {
            assert_eq!(press(code, false), Some(ApprovalDecision::Denied));
        }
        assert_eq!(press(KeyCode::Enter, true), None);
        assert_eq!(press(KeyCode::Char('w'), true), None);
        assert_eq!(
            key_decision(KeyEvent::from(KeyCode::Enter), false, true, false),
            Some(ApprovalDecision::Approved)
        );
        assert_eq!(
            key_decision(KeyEvent::from(KeyCode::Char('w')), false, true, true),
            Some(ApprovalDecision::ApprovedForWindow)
        );
    }

    #[test]
    fn resize_required_when_confirmation_would_be_clipped() {
        let fits = |width, height, summary: &str| {
            let mut t = Terminal::new(ratatui::backend::TestBackend::new(width, height)).unwrap();
            let mut visible = false;
            t.draw(|f| {
                visible = draw(
                    f,
                    "vm-central-read",
                    "confirm_preset",
                    summary,
                    Duration::from_secs(30),
                    None,
                    true,
                )
            })
            .unwrap();
            visible
        };
        assert!(fits(80, 24, "Confirm preset vm-central-read"));
        assert!(!fits(30, 12, "short"));
        assert!(!fits(80, 24, &"long\n".repeat(25)));
        assert!(!fits(60, 16, &"x".repeat(MAX_SUMMARY_CHARS)));
    }

    // Exercise the real raw-mode dialog in a disposable PTY, independently
    // of the OS keychain, system policy and other tests sharing the terminal.
    #[tokio::test]
    #[ignore = "interactive; run alone with --nocapture in a terminal"]
    async fn interactive_confirmation() {
        let mut req = ApprovalRequest::new(
            "demo".into(),
            "confirm_preset".into(),
            "Test request".into(),
        );
        req.timeout = Duration::from_secs(3);
        let answer = TuiApproval::confirmation().request(req).await;
        if std::io::stdin().is_terminal() && std::io::stderr().is_terminal() {
            println!("decision={:?}", answer.unwrap());
        } else {
            assert!(
                answer
                    .unwrap_err()
                    .to_string()
                    .contains("interactive stdin and stderr")
            );
        }
    }

    #[test]
    fn window_hint_spells_out_the_window() {
        let req = mcp_warden_core::approval::ApprovalRequest::new(
            "github-read".into(),
            "proxy_http".into(),
            "GET /x".into(),
        )
        .with_window(Some(600));
        let hint = format_window_label(&super::super::window_button(&req).unwrap());
        assert!(
            hint.starts_with(
                "[ W ] Approve for 10 min: every proxy_http call github-read allows runs \
                 without asking until "
            ),
            "{hint}"
        );
    }
}
