//! The dashboard itself.

use crate::{LogLine, Snapshot};
use crossbeam_channel::Receiver;
use ratatui::Frame;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, List, ListItem, Paragraph, Sparkline};
use std::collections::VecDeque;
use std::io;
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::Level;

const FRAME: Duration = Duration::from_millis(100);
const SAMPLE: Duration = Duration::from_secs(1);
const MAX_LOGS: usize = 500;

/// Bytes per second over time, newest first.
#[derive(Default)]
struct Rate {
    last_total: u64,
    history: VecDeque<u64>,
}

impl Rate {
    fn sample(&mut self, total: u64) {
        self.history.push_front(total.saturating_sub(self.last_total));
        self.history.truncate(300);
        self.last_total = total;
    }

    fn current(&self) -> u64 {
        self.history.front().copied().unwrap_or_default()
    }
}

/// Show the dashboard until the user quits or `shutdown` is cancelled.
/// Quitting cancels `shutdown`. Blocking, needs its own thread.
pub fn run_dashboard(
    snapshots: watch::Receiver<Snapshot>,
    logs: Receiver<LogLine>,
    shutdown: CancellationToken,
) -> io::Result<()> {
    let mut terminal = ratatui::try_init()?;
    let result = (|| {
        let (mut sent, mut received) = (Rate::default(), Rate::default());
        let mut recent = VecDeque::new();
        let mut last_sample = Instant::now();
        while !shutdown.is_cancelled() {
            recent.extend(logs.try_iter());
            recent.drain(..recent.len().saturating_sub(MAX_LOGS));
            let snapshot = snapshots.borrow().clone();
            if last_sample.elapsed() >= SAMPLE {
                last_sample = Instant::now();
                sent.sample(snapshot.bytes_sent);
                received.sample(snapshot.bytes_received);
            }
            terminal.draw(|frame| draw(frame, &snapshot, &sent, &received, &recent))?;
            if event::poll(FRAME)? && wants_to_quit(&event::read()?) {
                shutdown.cancel();
            }
        }
        Ok(())
    })();
    ratatui::restore();
    result
}

fn wants_to_quit(event: &Event) -> bool {
    let Event::Key(key) = event else { return false };
    match key.code {
        KeyCode::Char('q' | 'Q') => true,
        KeyCode::Char('c') => key.modifiers.contains(KeyModifiers::CONTROL),
        _ => false,
    }
}

fn draw(
    frame: &mut Frame,
    snapshot: &Snapshot,
    sent: &Rate,
    received: &Rate,
    logs: &VecDeque<LogLine>,
) {
    let [node, traffic, lists, log] = Layout::vertical([
        Constraint::Length(5),
        Constraint::Length(5),
        Constraint::Percentage(35),
        Constraint::Min(5),
    ])
    .areas(frame.area());

    let field = |name: &'static str, value: String| {
        Line::from(vec![Span::from(format!("{name:<9}")).dark_gray(), value.into()])
    };
    let network = format!(
        "{} known nodes, relaying {} circuits, {}",
        snapshot.known_nodes, snapshot.relayed_circuits, snapshot.nat
    );
    let lines = vec![
        field("Peer ID", snapshot.peer_id.clone()),
        field("Address", snapshot.listen.clone()),
        field("Network", network),
    ];
    let title = " cekyP2P · q to quit ";
    frame.render_widget(Paragraph::new(lines).block(Block::bordered().title(title)), node);

    let [left, right] = Layout::horizontal([Constraint::Fill(1); 2]).areas(traffic);
    draw_rate(frame, left, "Sent", sent, Color::Green);
    draw_rate(frame, right, "Received", received, Color::Yellow);

    let [left, right] = Layout::horizontal([Constraint::Fill(1); 2]).areas(lists);
    let peers = snapshot.peers.iter().map(|p| ListItem::new(format!("{}  {}", p.peer, p.path)));
    let title = format!(" Connected peers ({}) ", snapshot.peers.len());
    frame.render_widget(List::new(peers).block(Block::bordered().title(title)), left);

    let transfers = snapshot.transfers.iter().map(|t| {
        let arrow = if t.sending { '↑' } else { '↓' };
        let percent = (t.done * 100).checked_div(t.total).unwrap_or(100);
        ListItem::new(format!("{arrow} {percent:>3}%  {}", t.name))
    });
    let block = Block::bordered().title(" Transfers ");
    frame.render_widget(List::new(transfers).block(block), right);

    let visible = log.height.saturating_sub(2) as usize;
    let lines = logs.iter().skip(logs.len().saturating_sub(visible)).map(|line| {
        let color = match line.level {
            Level::ERROR => Color::Red,
            Level::WARN => Color::Yellow,
            Level::INFO => Color::Reset,
            _ => Color::DarkGray,
        };
        ListItem::new(Line::from(vec![
            Span::from(format!("{} ", line.time)).dark_gray(),
            Span::styled(line.text.clone(), Style::new().fg(color)),
        ]))
    });
    frame.render_widget(List::new(lines).block(Block::bordered().title(" Log ")), log);
}

fn draw_rate(frame: &mut Frame, area: Rect, label: &str, rate: &Rate, color: Color) {
    let title = format!(" {label} {}/s ", human_bytes(rate.current()));
    let sparkline = Sparkline::default()
        .block(Block::bordered().title(title))
        .data(&rate.history)
        .style(Style::new().fg(color));
    frame.render_widget(sparkline, area);
}

fn human_bytes(bytes: u64) -> String {
    match bytes {
        0..1024 => format!("{bytes} B"),
        1024..1_048_576 => format!("{:.1} KB", bytes as f64 / 1024.0),
        _ => format!("{:.1} MB", bytes as f64 / 1_048_576.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PeerRow, TransferRow};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    #[test]
    fn draws_the_state_of_the_node() {
        let snapshot = Snapshot {
            peer_id: "d647303843f5".into(),
            nat: "cone NAT".into(),
            peers: vec![PeerRow { peer: "aabbccdd".into(), path: "10.0.0.2:9741".into() }],
            transfers: vec![
                TransferRow { name: "half.zip".into(), sending: true, done: 5, total: 10 },
                TransferRow { name: "empty".into(), sending: false, done: 0, total: 0 },
            ],
            ..Default::default()
        };
        let mut sent = Rate::default();
        sent.sample(2048);
        let logs = VecDeque::from([LogLine {
            time: "12:00:00".into(),
            level: Level::INFO,
            text: "node started".into(),
        }]);
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal.draw(|f| draw(f, &snapshot, &sent, &Rate::default(), &logs)).unwrap();
        let screen = terminal.backend().to_string();
        for text in [
            "d647303843f5",
            "cone NAT",
            "Sent 2.0 KB/s",
            "Connected peers (1)",
            "aabbccdd  10.0.0.2:9741",
            "↑  50%  half.zip",
            "↓ 100%  empty",
            "12:00:00 node started",
        ] {
            assert!(screen.contains(text), "{text:?} is missing in\n{screen}");
        }
    }
}
