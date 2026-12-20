//! Popup overlays: help, confirmations, process detail, whois, column
//! setup, export chooser, statistics and the event log.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::symbols::Marker;
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Axis, Block, Borders, Cell, Chart, Clear, Dataset, GraphType, List, ListItem, ListState,
    Paragraph, Row, Table, Wrap,
};

use crate::app::{App, Mode};
use crate::export::ExportFormat;

/// Centered rect with the given percentage of the screen.
fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::vertical([
        Constraint::Percentage((100 - percent_y) / 2),
        Constraint::Percentage(percent_y),
        Constraint::Percentage((100 - percent_y) / 2),
    ])
    .split(r);

    Layout::horizontal([
        Constraint::Percentage((100 - percent_x) / 2),
        Constraint::Percentage(percent_x),
        Constraint::Percentage((100 - percent_x) / 2),
    ])
    .split(popup_layout[1])[1]
}

pub fn draw_popup(f: &mut Frame, app: &App, area: Rect) {
    match app.mode {
        Mode::Session => draw_session(f, app, area),
        Mode::Help => draw_help(f, app, area),
        Mode::Confirm => draw_confirm(f, app, area),
        Mode::ProcessDetail => draw_detail(f, app, area),
        Mode::Whois => draw_whois(f, app, area),
        Mode::ColumnSetup => draw_column_setup(f, app, area),
        Mode::SortSetup => draw_sort_setup(f, app, area),
        Mode::Export => draw_export(f, app, area),
        Mode::Stats => draw_stats(f, app, area),
        Mode::Log => draw_log(f, app, area),
        Mode::Chart => draw_chart(f, app, area),
        Mode::Rules => draw_rules(f, app, area),
        Mode::Profiles => draw_profiles(f, app, area),
        Mode::ContextMenu => draw_context_menu(f, app, area),
        Mode::Palette => draw_palette(f, app, area),
        Mode::Settings => draw_settings(f, app, area),
        Mode::Vt => draw_vt(f, app, area),
        _ => {}
    }
}

fn draw_session(f: &mut Frame, app: &App, area: Rect) {
    let Some(s) = &app.session else { return };
    let rect = centered_rect(94, 90, area);
    let view = if s.all { "all targets" } else { "new targets" };
    let block = popup_block(
        &format!("Session comparison · {}/60s · {view}", s.seconds()),
        app,
    );
    let inner = block.inner(rect);
    f.render_widget(Clear, rect);
    f.render_widget(block, rect);
    let [header, body, notice, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(inner);
    let accent = Style::default().fg(app.theme.accent);
    f.render_widget(
        Paragraph::new("  First seen  Last seen  Protocol  Remote  Count     + new since baseline")
            .style(accent),
        header,
    );
    let lines: Vec<_> = s
        .lines()
        .iter()
        .skip(s.offset)
        .take(body.height as usize)
        .map(|line| {
            if line.starts_with(' ') {
                Line::raw(line.as_str())
            } else {
                Line::styled(line.as_str(), Style::default().add_modifier(Modifier::BOLD))
            }
        })
        .collect();
    f.render_widget(Paragraph::new(lines), body);
    let status = if app.paused {
        "Paused · session clock continues"
    } else if let Some(error) = &app.snapshot_error {
        error
    } else {
        &s.notice
    };
    f.render_widget(Paragraph::new(status), notice);
    let restart = if s.complete() {
        " · n replace session"
    } else {
        ""
    };
    f.render_widget(
        Paragraph::new(format!(
            "Tab all/new · s save JSON · ↑↓ scroll · Esc hide{restart}"
        ))
        .style(accent),
        footer,
    );
}

fn popup_block(title: &str, app: &App) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(app.theme.accent))
        .title(Span::styled(
            format!(" {title} "),
            Style::default().add_modifier(Modifier::BOLD),
        ))
}

fn draw_help(f: &mut Frame, app: &App, area: Rect) {
    let rect = centered_rect(92, 85, area);
    let help = [
        ("Navigation", ""),
        ("Up/Down, j/k", "move selection"),
        ("PgUp/PgDn, Home/End", "scroll"),
        ("Space", "mark/unmark rows (batch actions)"),
        ("Shift+Up/Down/PgUp/PgDn", "mark a range of rows"),
        ("Enter", "process details (double-click too)"),
        ("Left/Right, h/l", "collapse/expand group (grouped view)"),
        ("", ""),
        ("Monitoring", ""),
        ("B", "bandwidth chart (Tab: total/selected)"),
        ("A", "rules: alerts + coloring (Tab: sections)"),
        ("alerts", "fire when a NEW endpoint matches an expression"),
        ("colors", "Wireshark-style row colors by expression"),
        ("P", "view profiles (apply/save the current view)"),
        ("M", "settings (interval, theme, EStats, GeoIP, ...)"),
        ("V", "VirusTotal lookup of the process (optional feature)"),
        ("", ""),
        ("Filtering", ""),
        ("Ctrl+P", "command palette (fuzzy search, Enter runs)"),
        ("/", "filter prompt (Up/Down: history)"),
        ("1-8", "presets: 1 tcp  2 udp  3 established  4 listen"),
        ("", "5 loopback  6 non-loopback  7 new  8 clear"),
        ("Ctrl+F then n/N", "search, next/previous match"),
        ("", ""),
        ("Filter syntax", ""),
        (
            "process=chrome",
            "field filters; fields: process path pid proto",
        ),
        ("", "state laddr raddr addr lport rport port service"),
        ("", "tx rx change loopback connected"),
        ("state=established", "= == != > >= < <= :  (contains)"),
        ("tx>1MB", "byte units for tx/rx (kb/mb/gb)"),
        ("laddr=192.168.*", "wildcards * and ?"),
        ("process~=^chrome", "regex with =~ / !~"),
        ("a and (b or not c)", "boolean logic, parentheses; && || !"),
        ("chrome", "bare text still searches every field"),
        ("", ""),
        ("Sorting", ""),
        ("s / S", "cycle sort column / reverse direction"),
        ("o", "sort order editor (multi-key, directions)"),
        ("click header", "sort by column (Shift: add key)"),
        ("", ""),
        ("View", ""),
        ("t / u", "toggle TCP / UDP visibility"),
        ("U", "toggle unconnected endpoints (listening, UDP)"),
        ("L", "toggle loopback visibility"),
        ("r", "toggle hostname resolution"),
        ("G", "toggle grouped-by-process view"),
        ("+ / -", "refresh interval faster/slower"),
        ("p", "pause/resume live updates"),
        ("F5", "refresh now"),
        ("F6", "watch selected process"),
        ("F7", "60s session comparison"),
        ("C", "column setup (show/hide, width, order)"),
        ("i", "statistics"),
        ("g", "event log (opened/closed/user events)"),
        ("", ""),
        ("Actions", ""),
        (
            "c",
            if crate::actions::CLOSE_SUPPORTED {
                "close selected/marked ESTABLISHED TCP connection(s)"
            } else {
                "individual connection closing is unavailable on macOS"
            },
        ),
        ("K", "end process(es) of selected/marked rows"),
        ("w", "whois lookup of remote address"),
        ("e", "export table (CSV/TSV/JSON/TXT)"),
        ("Ctrl+C", "copy row (TSV of marked rows when any)"),
        ("Ctrl+Shift+C", "copy visible table (TSV)"),
        ("x", "clear marks/filter/search"),
        ("q / Esc", "quit (close popup first)"),
    ];
    // Two-column grid: balanced halves, aligned key columns, section
    // headers kept in place.
    enum HelpItem<'a> {
        Header(&'a str),
        Kv(&'a str, &'a str),
    }
    let items: Vec<HelpItem> = help
        .iter()
        .filter_map(|(k, v)| {
            if k.is_empty() && v.is_empty() {
                None // pure spacer
            } else if v.is_empty() {
                Some(HelpItem::Header(k))
            } else {
                Some(HelpItem::Kv(k, v))
            }
        })
        .collect();
    let mid = items.len().div_ceil(2);
    let (left, right) = items.split_at(mid);

    let key_style = Style::default()
        .fg(app.theme.normal)
        .add_modifier(Modifier::BOLD);
    let header_style = Style::default()
        .fg(app.theme.accent)
        .add_modifier(Modifier::BOLD);
    let dim_style = Style::default().fg(app.theme.dim);

    let page = rect.height.saturating_sub(2) as usize; // borders
    let total_rows = left.len().max(right.len());
    let max_offset = total_rows.saturating_sub(page);
    let offset = (app.help_scroll as usize).min(max_offset);

    let mut rows: Vec<Row> = Vec::with_capacity(page);
    for i in offset..total_rows {
        let mut cells: Vec<Cell> = Vec::with_capacity(5);
        for (side, last) in [(left.get(i), false), (right.get(i), true)] {
            let (a, b) = match side {
                Some(HelpItem::Header(h)) => (
                    Cell::from(Line::from(Span::styled(*h, header_style))),
                    Cell::from(""),
                ),
                Some(HelpItem::Kv(k, v)) => (
                    Cell::from(Line::from(Span::styled(*k, key_style))),
                    Cell::from(Line::from(Span::styled(*v, dim_style))),
                ),
                None => (Cell::from(""), Cell::from("")),
            };
            cells.push(a);
            cells.push(b);
            if !last {
                cells.push(Cell::from("")); // gutter between the two sides
            }
        }
        rows.push(Row::new(cells));
    }

    let table = Table::new(
        rows,
        [
            Constraint::Length(23),
            Constraint::Min(12),
            Constraint::Length(3),
            Constraint::Length(23),
            Constraint::Min(12),
        ],
    )
    .column_spacing(1)
    .block(popup_block("Help — tcptui", app).title_bottom(Span::styled(
        "j/k: scroll   PgUp/PgDn: page   Esc: close",
        Style::default().fg(app.theme.changed),
    )));
    f.render_widget(Clear, rect);
    f.render_widget(table, rect);
}

fn draw_confirm(f: &mut Frame, app: &App, area: Rect) {
    let rect = centered_rect(60, 40, area);
    let text = app
        .confirm
        .as_ref()
        .map(|c| c.describe())
        .unwrap_or_else(|| "Nothing to confirm".into());
    let lines: Vec<Line> = text
        .lines()
        .map(|l| {
            Line::from(Span::styled(
                l.to_string(),
                Style::default().fg(app.theme.normal),
            ))
        })
        .chain(std::iter::once(Line::from("")))
        .chain(std::iter::once(Line::from(Span::styled(
            "Enter: confirm    Esc/n: cancel",
            Style::default()
                .fg(app.theme.changed)
                .add_modifier(Modifier::BOLD),
        ))))
        .collect();
    let paragraph = Paragraph::new(lines)
        .block(popup_block("Confirm action", app))
        .wrap(Wrap { trim: true });
    f.render_widget(Clear, rect);
    f.render_widget(paragraph, rect);
}

fn draw_detail(f: &mut Frame, app: &App, area: Rect) {
    let rect = centered_rect(75, 80, area);
    let lines: Vec<Line> = app
        .detail_lines
        .iter()
        .map(|l| {
            Line::from(Span::styled(
                l.clone(),
                Style::default().fg(app.theme.normal),
            ))
        })
        .collect();
    let paragraph = Paragraph::new(lines)
        .block(popup_block(
            &format!("Process details — PID {}", app.detail_pid.unwrap_or(0)),
            app,
        ))
        .wrap(Wrap { trim: false })
        .scroll((app.detail_scroll, 0));
    f.render_widget(Clear, rect);
    f.render_widget(paragraph, rect);
}

fn draw_whois(f: &mut Frame, app: &App, area: Rect) {
    let rect = centered_rect(70, 80, area);
    let Some(state) = &app.whois else {
        return;
    };
    let body: Vec<Line> = if state.loading {
        vec![Line::from(Span::styled(
            format!("Querying whois for {} …", state.addr),
            Style::default().fg(app.theme.changed),
        ))]
    } else {
        state
            .text
            .as_deref()
            .unwrap_or("(no data)")
            .lines()
            .map(|l| {
                Line::from(Span::styled(
                    l.to_string(),
                    Style::default().fg(app.theme.normal),
                ))
            })
            .collect()
    };
    let paragraph = Paragraph::new(body)
        .block(popup_block(&format!("Whois — {}", state.addr), app))
        .wrap(Wrap { trim: false })
        .scroll((state.scroll, 0));
    f.render_widget(Clear, rect);
    f.render_widget(paragraph, rect);
}

fn draw_column_setup(f: &mut Frame, app: &App, area: Rect) {
    let rect = centered_rect(60, 70, area);
    let mut items: Vec<ListItem> = Vec::new();
    for (idx, col) in app.column_order.iter().enumerate() {
        let hidden = app.column_hidden.contains(col);
        let width = *app.column_width.get(col).unwrap_or(&col.default_width());
        let marker = if hidden { " [hidden]" } else { "" };
        let style = if idx == app.column_cursor {
            Style::default()
                .fg(app.theme.selected_fg)
                .bg(app.theme.selected_bg)
                .add_modifier(Modifier::BOLD)
        } else if hidden {
            Style::default().fg(app.theme.dim)
        } else {
            Style::default().fg(app.theme.normal)
        };
        items.push(ListItem::new(Line::from(Span::styled(
            format!("{:<16} w={:<3}{}", col.header(), width, marker),
            style,
        ))));
    }
    items.push(ListItem::new(Line::from("")));
    items.push(ListItem::new(Line::from(Span::styled(
        "Space:show/hide  ←/→:move  +/-:width  r:reset  Esc:close&save",
        Style::default().fg(app.theme.changed),
    ))));
    let list = List::new(items)
        .block(popup_block("Column setup", app))
        .highlight_style(Style::default().bg(app.theme.selected_bg));
    let mut state = ListState::default();
    state.select(Some(app.column_cursor));
    f.render_widget(Clear, rect);
    f.render_stateful_widget(list, rect, &mut state);
}

/// Multi-key sort order editor (`o`).
fn draw_sort_setup(f: &mut Frame, app: &App, area: Rect) {
    let rect = centered_rect(55, 65, area);
    let mut items: Vec<ListItem> = Vec::new();

    items.push(ListItem::new(Line::from(Span::styled(
        "Sort priority (top of the table applies first)",
        Style::default()
            .fg(app.theme.accent)
            .add_modifier(Modifier::BOLD),
    ))));
    items.push(ListItem::new(Line::from("")));

    for (idx, col) in app.sortable_columns().iter().enumerate() {
        let pos = app.sort.iter().position(|k| k.col == *col);
        let line = match pos {
            Some(p) => {
                let key = &app.sort[p];
                format!(
                    "{} {:<2} {:<16} {}",
                    p + 1,
                    if key.desc { '↓' } else { '↑' },
                    col.header(),
                    if p == 0 { "(primary)" } else { "" }
                )
            }
            None => format!("  ·  {:<16}", col.header()),
        };
        let style = if idx == app.sort_cursor {
            Style::default()
                .fg(app.theme.selected_fg)
                .bg(app.theme.selected_bg)
                .add_modifier(Modifier::BOLD)
        } else if pos.is_some() {
            Style::default().fg(app.theme.normal)
        } else {
            Style::default().fg(app.theme.dim)
        };
        items.push(ListItem::new(Line::from(Span::styled(line, style))));
    }

    items.push(ListItem::new(Line::from("")));
    items.push(ListItem::new(Line::from(Span::styled(
        "Space:toggle/add  x:remove  </>:priority  r:reset  Esc:close&save",
        Style::default().fg(app.theme.changed),
    ))));

    let list = List::new(items).block(popup_block("Sort order", app));
    f.render_widget(Clear, rect);
    f.render_widget(list, rect);
}

fn draw_export(f: &mut Frame, app: &App, area: Rect) {
    let rect = centered_rect(50, 30, area);
    let sel = app.export_sel;
    let fmt_line = |fmt: ExportFormat| -> String {
        let mark = if sel.fmt == fmt { "[x] " } else { "[ ] " };
        format!("{mark}{}", fmt.name().to_uppercase())
    };
    let lines = vec![
        Line::from(Span::styled(
            "Export format",
            Style::default()
                .fg(app.theme.accent)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(fmt_line(ExportFormat::Csv)),
        Line::from(fmt_line(ExportFormat::Tsv)),
        Line::from(fmt_line(ExportFormat::Json)),
        Line::from(fmt_line(ExportFormat::Txt)),
        Line::from(""),
        Line::from(format!(
            "Scope: {} (Tab toggles)",
            if sel.all {
                "all endpoints"
            } else {
                "visible rows"
            }
        )),
        Line::from(""),
        Line::from(Span::styled(
            "c/t/j/x:format  Tab:scope  Enter:export  Esc:cancel",
            Style::default().fg(app.theme.changed),
        )),
    ];
    let paragraph = Paragraph::new(lines).block(popup_block("Export", app));
    f.render_widget(Clear, rect);
    f.render_widget(paragraph, rect);
}

fn draw_stats(f: &mut Frame, app: &App, area: Rect) {
    let rect = centered_rect(55, 60, area);

    // Top processes by endpoint count.
    let mut by_proc: std::collections::BTreeMap<String, usize> = Default::default();
    for r in &app.rows {
        *by_proc.entry(r.process_display()).or_default() += 1;
    }
    let mut top: Vec<(String, usize)> = by_proc.into_iter().collect();
    top.sort_by_key(|(_, count)| std::cmp::Reverse(*count));

    let mut lines = vec![
        Line::from(Span::styled(
            "Endpoint statistics",
            Style::default()
                .fg(app.theme.accent)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(format!("Total endpoints : {}", app.stats.total)),
        Line::from(format!("TCP             : {}", app.stats.tcp)),
        Line::from(format!("  ESTABLISHED   : {}", app.stats.established)),
        Line::from(format!("  LISTEN        : {}", app.stats.listening)),
        Line::from(format!("  TIME_WAIT     : {}", app.stats.time_wait)),
        Line::from(format!("  CLOSE_WAIT    : {}", app.stats.close_wait)),
        Line::from(format!("UDP             : {}", app.stats.udp)),
        Line::from(format!(
            "Uptime          : {}s ({} snapshots)",
            app.started.elapsed().as_secs(),
            app.snapshot_count
        )),
        Line::from(""),
        Line::from(Span::styled(
            "Top processes",
            Style::default()
                .fg(app.theme.accent)
                .add_modifier(Modifier::BOLD),
        )),
    ];
    for (name, count) in top.iter().take(10) {
        lines.push(Line::from(format!("{count:>4}  {name}")));
    }

    // Top talkers by transferred bytes (EStats); hidden when unavailable.
    let mut traffic: std::collections::HashMap<String, (u64, u64)> = Default::default();
    for r in &app.visible {
        if let (Some(tx), Some(rx)) = (r.tx_bytes, r.rx_bytes) {
            let e = traffic.entry(r.process_display()).or_default();
            e.0 += tx;
            e.1 += rx;
        }
    }
    let mut talkers: Vec<(String, u64, u64)> = traffic
        .into_iter()
        .map(|(name, (tx, rx))| (name, tx, rx))
        .collect();
    talkers.sort_by_key(|(_, tx, rx)| std::cmp::Reverse(tx + rx));
    if !talkers.is_empty() && talkers.iter().any(|(_, tx, rx)| tx + rx > 0) {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Top processes by traffic",
            Style::default()
                .fg(app.theme.accent)
                .add_modifier(Modifier::BOLD),
        )));
        for (name, tx, rx) in talkers.iter().take(10) {
            lines.push(Line::from(format!(
                "↑{:<9} ↓{:<9} {}",
                crate::model::format_bytes(*tx),
                crate::model::format_bytes(*rx),
                name
            )));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Esc/i: close",
        Style::default().fg(app.theme.changed),
    )));
    let paragraph = Paragraph::new(lines)
        .block(popup_block("Statistics", app))
        .wrap(Wrap { trim: false });
    f.render_widget(Clear, rect);
    f.render_widget(paragraph, rect);
}

fn draw_log(f: &mut Frame, app: &App, area: Rect) {
    let rect = centered_rect(80, 80, area);
    let entries = app.filtered_log();
    let total = entries.len();
    let height = rect.height.saturating_sub(2) as usize;
    // Keep the newest entries visible; respect manual scrolling.
    let max_scroll = total.saturating_sub(height);
    let scroll = app.log_scroll.min(max_scroll);
    let visible_slice: Vec<ListItem> = entries
        .iter()
        .skip(scroll)
        .take(height)
        .map(|e| {
            let (color, msg) = if e.message.starts_with("OPEN") {
                (app.theme.new, e.message.clone())
            } else if e.message.starts_with("CLOSE") {
                (app.theme.deleted, e.message.clone())
            } else {
                (app.theme.changed, e.message.clone())
            };
            ListItem::new(Line::from(Span::styled(
                format!("{}  {}", e.at.format("%H:%M:%S"), msg),
                Style::default().fg(color),
            )))
        })
        .collect();
    let filter_desc = app
        .log_filter
        .as_deref()
        .map(|f| format!(" filter:{f}"))
        .unwrap_or_default();
    let mut items = visible_slice;
    if let Some(input) = &app.log_input {
        items.push(ListItem::new(Line::from(vec![
            Span::styled("filter> ", Style::default().fg(app.theme.accent)),
            Span::raw(input.value.clone()),
            Span::styled("▏", Style::default().fg(app.theme.dim)),
        ])));
    }
    let list = List::new(items).block(popup_block(
        &format!("Event log — {total} entries{filter_desc} (/ filter, E export, c copy)"),
        app,
    ));
    f.render_widget(Clear, rect);
    f.render_widget(list, rect);
}

/// Bandwidth chart popup (`B`): rolling per-interval Tx/Rx deltas.
fn draw_chart(f: &mut Frame, app: &App, area: Rect) {
    use crate::app::BwView;
    use crate::model::format_bytes;

    let rect = centered_rect(80, 55, area);
    let series = match app.bw_view {
        BwView::Total => &app.bw_total,
        BwView::Selected => &app.bw_selected,
    };
    let tx_points: Vec<(f64, f64)> = series
        .iter()
        .enumerate()
        .map(|(i, (t, _))| (i as f64, *t as f64))
        .collect();
    let rx_points: Vec<(f64, f64)> = series
        .iter()
        .enumerate()
        .map(|(i, (_, r))| (i as f64, *r as f64))
        .collect();

    let peak = series.iter().map(|(t, r)| (*t).max(*r)).max().unwrap_or(0);
    let y_max = if peak == 0 {
        1024.0
    } else {
        peak as f64 * 1.15
    };
    let x_max = series.len().max(2) as f64;

    let tx: u64 = series.iter().map(|(t, _)| *t).sum();
    let rx: u64 = series.iter().map(|(_, r)| *r).sum();
    let n = series.len().max(1) as u64;

    let subject = match (
        app.bw_view,
        app.bw_selected_id
            .as_ref()
            .and_then(|id| app.rows.iter().find(|r| &r.id == id)),
    ) {
        (BwView::Selected, Some(row)) => {
            format!(
                "selected: {} {} -> {}",
                row.process_display(),
                row.local_display(),
                row.remote_display()
            )
        }
        (BwView::Selected, None) => "selected endpoint (gone)".to_string(),
        _ => "total system".to_string(),
    };
    let title = format!(
        "Bandwidth · {} · avg ↑{}/s ↓{}/s · Tab: switch series",
        subject,
        format_bytes(tx / n),
        format_bytes(rx / n),
    );

    let datasets = vec![
        Dataset::default()
            .name(format!("Tx {}", format_bytes(tx)))
            .marker(Marker::Braille)
            .graph_type(GraphType::Line)
            .style(Style::default().fg(app.theme.new))
            .data(&tx_points),
        Dataset::default()
            .name(format!("Rx {}", format_bytes(rx)))
            .marker(Marker::Braille)
            .graph_type(GraphType::Line)
            .style(Style::default().fg(app.theme.changed))
            .data(&rx_points),
    ];

    let x_labels = vec!["-2m".to_string(), "-1m".to_string(), "now".to_string()];
    let y_labels = vec![
        "0".to_string(),
        format_bytes((y_max / 2.0) as u64),
        format_bytes(peak.max(1)),
    ];

    let mut chart = Chart::new(datasets)
        .x_axis(
            Axis::default()
                .title("time")
                .bounds([0.0, x_max])
                .labels(x_labels),
        )
        .y_axis(
            Axis::default()
                .title("bytes/interval")
                .bounds([0.0, y_max])
                .labels(y_labels),
        );
    let counter_message = if !app.estats_enabled {
        Some("Traffic counters disabled — enable in settings (M)")
    } else if app.bw_total.is_empty() {
        Some("Waiting for eligible TCP traffic samples")
    } else {
        None
    };
    if let Some(counter_message) = counter_message {
        chart = chart.block(
            popup_block(&title, app)
                .title(Span::styled(
                    format!("  [{counter_message}]  "),
                    Style::default().fg(app.theme.deleted),
                ))
                .title_bottom(Span::styled(
                    "Esc: close    Tab: total/selected",
                    Style::default().fg(app.theme.changed),
                )),
        );
    } else {
        chart = chart.block(popup_block(&title, app).title_bottom(Span::styled(
            "Esc: close    Tab: total/selected",
            Style::default().fg(app.theme.changed),
        )));
    }
    f.render_widget(Clear, rect);
    f.render_widget(chart, rect);
}

/// Rules popup (`A`): alert rules and coloring rules in two tabs, with an
/// inline input for adding new rules.
fn draw_rules(f: &mut Frame, app: &App, area: Rect) {
    use crate::app::RulesTab;
    let rect = centered_rect(65, 70, area);

    let mut items: Vec<ListItem> = Vec::new();
    let (tab_name, other_name) = match app.rules_tab {
        RulesTab::Alerts => ("Alerts", "Colors"),
        RulesTab::Colors => ("Colors", "Alerts"),
    };
    items.push(ListItem::new(Line::from(vec![
        Span::styled(
            format!(" [{tab_name}] "),
            Style::default()
                .fg(app.theme.selected_fg)
                .bg(app.theme.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" {other_name} "),
            Style::default().fg(app.theme.dim),
        ),
        Span::styled("  (Tab switches)", Style::default().fg(app.theme.dim)),
    ])));
    items.push(ListItem::new(Line::from("")));

    match app.rules_tab {
        RulesTab::Alerts => {
            if app.alerts.is_empty() {
                items.push(ListItem::new(Line::from(Span::styled(
                    "No alert rules. Press 'a' to add one.",
                    Style::default().fg(app.theme.dim),
                ))));
            }
            for (idx, a) in app.alerts.iter().enumerate() {
                let style = if idx == app.rules_cursor {
                    Style::default()
                        .fg(app.theme.selected_fg)
                        .bg(app.theme.selected_bg)
                        .add_modifier(Modifier::BOLD)
                } else if a.enabled {
                    Style::default().fg(app.theme.normal)
                } else {
                    Style::default().fg(app.theme.dim)
                };
                items.push(ListItem::new(Line::from(Span::styled(
                    format!(
                        "[{}] {}",
                        if a.enabled { "x" } else { " " },
                        a.kind.describe()
                    ),
                    style,
                ))));
            }
        }
        RulesTab::Colors => {
            if app.color_rules.is_empty() {
                items.push(ListItem::new(Line::from(Span::styled(
                    "No coloring rules. Press 'a' to add one.",
                    Style::default().fg(app.theme.dim),
                ))));
            }
            for (idx, c) in app.color_rules.iter().enumerate() {
                let style = if idx == app.rules_cursor {
                    Style::default()
                        .fg(app.theme.selected_fg)
                        .bg(app.theme.selected_bg)
                        .add_modifier(Modifier::BOLD)
                } else {
                    c.style
                };
                items.push(ListItem::new(Line::from(Span::styled(
                    format!(
                        "[{}] {}",
                        if c.enabled { "x" } else { " " },
                        c.kind.describe()
                    ),
                    style,
                ))));
            }
        }
    }

    items.push(ListItem::new(Line::from("")));
    if let Some(input) = &app.rules_input {
        let hint = match app.rules_tab {
            RulesTab::Alerts => "alert expression, e.g. process=python",
            RulesTab::Colors => "expr | fg=cyan bold, e.g. rport=443 | fg=cyan",
        };
        items.push(ListItem::new(Line::from(vec![
            Span::styled("add> ", Style::default().fg(app.theme.accent)),
            Span::raw(input.value.clone()),
            Span::styled("▏", Style::default().fg(app.theme.dim)),
        ])));
        items.push(ListItem::new(Line::from(Span::styled(
            format!("({hint} — Enter saves, Esc cancels)"),
            Style::default().fg(app.theme.dim),
        ))));
    } else {
        items.push(ListItem::new(Line::from(Span::styled(
            "a:add  Space:enable/disable  x:remove  Tab:switch  Esc:close&save",
            Style::default().fg(app.theme.changed),
        ))));
    }

    let list = List::new(items).block(popup_block("Rules", app));
    f.render_widget(Clear, rect);
    f.render_widget(list, rect);
}

/// Named view profiles popup (`P`).
fn draw_profiles(f: &mut Frame, app: &App, area: Rect) {
    let rect = centered_rect(60, 55, area);
    let mut items: Vec<ListItem> = Vec::new();

    if app.profiles.is_empty() {
        items.push(ListItem::new(Line::from(Span::styled(
            "No profiles saved. Press 's' to capture the current view.",
            Style::default().fg(app.theme.dim),
        ))));
    }
    for (idx, profile) in app.profiles.iter().enumerate() {
        let style = if idx == app.profile_cursor {
            Style::default()
                .fg(app.theme.selected_fg)
                .bg(app.theme.selected_bg)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(app.theme.normal)
        };
        let desc = profile.filter.as_deref().unwrap_or("(no filter)");
        items.push(ListItem::new(Line::from(Span::styled(
            format!("{:<16} {}", profile.name, desc),
            style,
        ))));
    }

    items.push(ListItem::new(Line::from("")));
    if let Some(input) = &app.profile_input {
        items.push(ListItem::new(Line::from(vec![
            Span::styled("name> ", Style::default().fg(app.theme.accent)),
            Span::raw(input.value.clone()),
            Span::styled("▏", Style::default().fg(app.theme.dim)),
        ])));
        items.push(ListItem::new(Line::from(Span::styled(
            "(Enter saves the current view under this name, Esc cancels)",
            Style::default().fg(app.theme.dim),
        ))));
    } else {
        items.push(ListItem::new(Line::from(Span::styled(
            "Enter:apply  s:save  e:export  i:import  x:delete  Esc:close&save",
            Style::default().fg(app.theme.changed),
        ))));
    }

    let list = List::new(items).block(popup_block("View profiles", app));
    f.render_widget(Clear, rect);
    f.render_widget(list, rect);
}

/// Settings popup (`M`): live-editable view preferences.
fn draw_settings(f: &mut Frame, app: &App, area: Rect) {
    let rect = centered_rect(55, 60, area);

    let geo_state = match (&app.geo, app.geoip_enabled) {
        (Some(_), _) => format!("on — {}", app.geoip_path),
        (None, true) => format!("on (db missing) — {}", app.geoip_path),
        (None, false) => "off".to_string(),
    };
    let rows: Vec<(&str, String)> = vec![
        (
            "Refresh interval",
            format!("{} ms", app.refresh_interval.as_millis()),
        ),
        ("Resolve addresses", on_off(app.toggles.resolve)),
        ("Show TCP", on_off(app.toggles.show_tcp)),
        ("Show UDP", on_off(app.toggles.show_udp)),
        (
            "Show unconnected endpoints",
            on_off(app.toggles.show_unconnected),
        ),
        ("Show loopback", on_off(app.toggles.show_loopback)),
        ("Grouped view", on_off(app.grouped)),
        ("Theme", app.theme_name.clone()),
        (crate::net::TRAFFIC_SOURCE, on_off(app.estats_enabled)),
        ("GeoIP country column", geo_state),
        ("Bell on alerts", on_off(app.bell_enabled)),
    ];

    let mut items: Vec<ListItem> = Vec::new();
    for (idx, (label, value)) in rows.iter().enumerate() {
        let style = if idx == app.settings_cursor {
            Style::default()
                .fg(app.theme.selected_fg)
                .bg(app.theme.selected_bg)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(app.theme.normal)
        };
        items.push(ListItem::new(Line::from(Span::styled(
            format!("{:<28} {}", label, value),
            style,
        ))));
    }
    items.push(ListItem::new(Line::from("")));
    if let Some(input) = &app.settings_input {
        items.push(ListItem::new(Line::from(vec![
            Span::styled("geoip path> ", Style::default().fg(app.theme.accent)),
            Span::raw(input.value.clone()),
            Span::styled("▏", Style::default().fg(app.theme.dim)),
        ])));
        items.push(ListItem::new(Line::from(Span::styled(
            "(Enter applies and tries to open the database, Esc cancels)",
            Style::default().fg(app.theme.dim),
        ))));
    } else {
        items.push(ListItem::new(Line::from(Span::styled(
            "Space/Enter:toggle  +/-:adjust  e:edit GeoIP path  Esc:close&save",
            Style::default().fg(app.theme.changed),
        ))));
    }

    let list = List::new(items).block(popup_block("Settings", app));
    f.render_widget(Clear, rect);
    f.render_widget(list, rect);
}

fn on_off(b: bool) -> String {
    if b {
        "on".to_string()
    } else {
        "off".to_string()
    }
}

/// Command palette (Ctrl+P).
fn draw_palette(f: &mut Frame, app: &App, area: Rect) {
    let rect = centered_rect(50, 55, area);
    let matches = crate::app::palette_matches(&app.palette_input.value);
    let mut items: Vec<ListItem> = Vec::new();
    for (idx, cmd) in matches.iter().enumerate() {
        let style = if idx == app.palette_cursor {
            Style::default()
                .fg(app.theme.selected_fg)
                .bg(app.theme.selected_bg)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(app.theme.normal)
        };
        items.push(ListItem::new(Line::from(Span::styled(
            format!(" {}", cmd.label()),
            style,
        ))));
    }
    if matches.is_empty() {
        items.push(ListItem::new(Line::from(Span::styled(
            " no matching command",
            Style::default().fg(app.theme.dim),
        ))));
    }
    items.push(ListItem::new(Line::from("")));
    items.push(ListItem::new(Line::from(vec![
        Span::styled("> ", Style::default().fg(app.theme.accent)),
        Span::raw(app.palette_input.value.clone()),
        Span::styled("▏", Style::default().fg(app.theme.dim)),
    ])));
    items.push(ListItem::new(Line::from(Span::styled(
        "type to filter · Up/Down select · Enter run · Esc close",
        Style::default().fg(app.theme.changed),
    ))));
    let list = List::new(items).block(popup_block("Command palette", app));
    f.render_widget(Clear, rect);
    f.render_widget(list, rect);
}

/// Right-click context menu.
fn draw_context_menu(f: &mut Frame, app: &App, area: Rect) {
    let rect = centered_rect(35, 45, area);
    let mut items: Vec<ListItem> = Vec::new();
    for (idx, item) in app.ctx_menu.iter().enumerate() {
        let style = if idx == app.ctx_cursor {
            Style::default()
                .fg(app.theme.selected_fg)
                .bg(app.theme.selected_bg)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(app.theme.normal)
        };
        items.push(ListItem::new(Line::from(Span::styled(
            format!(" {}", item.label()),
            style,
        ))));
    }
    items.push(ListItem::new(Line::from("")));
    items.push(ListItem::new(Line::from(Span::styled(
        "Enter:run  Esc:close",
        Style::default().fg(app.theme.changed),
    ))));
    let list = List::new(items).block(popup_block("Actions", app));
    f.render_widget(Clear, rect);
    f.render_widget(list, rect);
}

/// VirusTotal report popup (`V`).
fn draw_vt(f: &mut Frame, app: &App, area: Rect) {
    let rect = centered_rect(70, 60, area);
    let Some(state) = &app.vt_state else {
        return;
    };
    let body: Vec<Line> = if state.loading {
        vec![Line::from(Span::styled(
            format!("Hashing and querying VirusTotal for {} ...", state.subject),
            Style::default().fg(app.theme.changed),
        ))]
    } else {
        state
            .text
            .as_deref()
            .unwrap_or("(no data)")
            .lines()
            .map(|l| {
                Line::from(Span::styled(
                    l.to_string(),
                    Style::default().fg(app.theme.normal),
                ))
            })
            .collect()
    };
    let title = format!("VirusTotal — {}", state.subject);
    let paragraph = Paragraph::new(body)
        .block(popup_block(&title, app))
        .wrap(Wrap { trim: false })
        .scroll((state.scroll, 0));
    f.render_widget(Clear, rect);
    f.render_widget(paragraph, rect);
}
