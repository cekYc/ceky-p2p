//! Captures `tracing` events for the dashboard.

use chrono::Local;
use crossbeam_channel::{Receiver, Sender, bounded};
use std::fmt::Write;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;

/// Lines kept while nobody reads them. Further lines are dropped.
const QUEUE: usize = 1024;

#[derive(Debug, Clone)]
pub struct LogLine {
    pub time: String,
    pub level: Level,
    pub text: String,
}

/// A `tracing` layer that hands formatted events to a channel.
pub struct LogLayer {
    lines: Sender<LogLine>,
}

impl LogLayer {
    pub fn new() -> (Self, Receiver<LogLine>) {
        let (lines, receiver) = bounded(QUEUE);
        (Self { lines }, receiver)
    }
}

impl<S: Subscriber> Layer<S> for LogLayer {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let mut text = LineBuilder::default();
        event.record(&mut text);
        let _ = self.lines.try_send(LogLine {
            time: Local::now().format("%H:%M:%S").to_string(),
            level: *event.metadata().level(),
            text: text.message + &text.fields,
        });
    }
}

/// Collects the message first and the other fields as ` name=value` after it.
#[derive(Default)]
struct LineBuilder {
    message: String,
    fields: String,
}

impl Visit for LineBuilder {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let _ = match field.name() {
            "message" => write!(self.message, "{value:?}"),
            name => write!(self.fields, " {name}={value:?}"),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::prelude::*;

    #[test]
    fn message_comes_first_and_a_full_queue_does_not_block() {
        let (layer, lines) = LogLayer::new();
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            for port in 0..QUEUE + 10 {
                tracing::warn!(port, "listening");
            }
        });
        let first = lines.recv().unwrap();
        assert_eq!(first.text, "listening port=0");
        assert_eq!(first.level, Level::WARN);
        assert_eq!(lines.len(), QUEUE - 1);
    }
}
