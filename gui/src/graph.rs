use crate::presenter::{PeerDisplayState, View};
use std::f64::consts::PI;
use std::fmt::Write;

pub const CENTER: f64 = 320.0;
pub const INNER_RADIUS: f64 = 120.0;
pub const OUTER_RADIUS: f64 = 200.0;
pub const OFFLINE_RADIUS: f64 = 260.0;
const MIN_SECTOR: f64 = 30.0 * PI / 180.0;
const SECTOR_GAP: f64 = 4.0 * PI / 180.0;
/// Room for one node on a ring. Members that do not fit go to a second ring outside the first.
const NODE_SPACING: f64 = 24.0;
const RING_STEP: f64 = 22.0;
const MAX_RINGS: usize = 5;
// Sizes on the screen, which do not change with the zoom.
const SYMBOL: f64 = 18.0;
const NAME_HEIGHT: f64 = 20.0;
/// From a symbol down to the middle of its name.
const BELOW_SYMBOL: f64 = 21.0;
/// The usual width of the name of a member.
const USUAL_NAME: f64 = 70.0;

#[derive(Debug, Clone, PartialEq)]
pub struct GraphNode {
    pub rid: u64,
    pub name: String,
    pub x: f64,
    pub y: f64,
    pub state: PeerDisplayState,
    pub other_networks: usize,
    pub dimmed: bool,
    /// From this zoom on the name is shown.
    pub name_zoom: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NetworkLabel {
    pub name: String,
    /// On the last ring.
    pub x: f64,
    pub y: f64,
    /// From there to the middle of the name, in pixels on the screen.
    pub away: (f64, f64),
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Graph {
    pub nodes: Vec<GraphNode>,
    pub networks: Vec<NetworkLabel>,
    pub direct_edges: String,
    pub relay_edges: String,
    /// From the centre to the last ring.
    pub extent: f64,
}

fn ring_radius(state: PeerDisplayState) -> Option<f64> {
    if state.authenticated() {
        Some(INNER_RADIUS)
    } else {
        state.online().then_some(OUTER_RADIUS)
    }
}

pub fn dashed_path(x0: f64, y0: f64, x1: f64, y1: f64, dash: f64, gap: f64, output: &mut String) {
    let (dx, dy) = (x1 - x0, y1 - y0);
    let length = (dx * dx + dy * dy).sqrt();
    if length <= f64::EPSILON {
        return;
    }
    let (ux, uy) = (dx / length, dy / length);
    let mut t = 0.0;
    while t < length {
        let end = (t + dash).min(length);
        let _ = write!(
            output,
            "M{:.1} {:.1} L{:.1} {:.1} ",
            x0 + ux * t,
            y0 + uy * t,
            x0 + ux * end,
            y0 + uy * end
        );
        t += dash + gap;
    }
}

/// About the width of a name below its node, which does not change with the zoom.
fn label_width(name: &str) -> f64 {
    (name.chars().count() as f64 * 7.0).min(96.0) + 12.0
}

/// From which zoom on each name has room. Connected members come first; the name of another
/// member gives way to theirs, and no name covers the symbol of a member below it or the name of a
/// network.
fn place_names(nodes: &mut [GraphNode], networks: &[NetworkLabel]) {
    const SYMBOL_AND_NAME: f64 = 40.0;
    // A member of more networks has "+1" or more behind the name.
    let width = |node: &GraphNode| {
        label_width(&node.name) + if node.other_networks > 0 { 20.0 } else { 0.0 }
    };
    let widths: Vec<f64> = nodes.iter().map(width).collect();
    let rank = |i: usize| (nodes[i].dimmed, !nodes[i].state.authenticated(), i);
    // The zoom at which two things leave each other sideways or up and down.
    let apart = |width: f64, dx: f64, height: f64, dy: f64| {
        (width / dx.abs().max(1e-6)).min(height / dy.abs().max(1e-6))
    };
    let zooms: Vec<f64> = (0..nodes.len())
        .map(|i| {
            let mut zoom: f64 = 0.0;
            for j in (0..nodes.len()).filter(|j| *j != i) {
                let (dx, dy) = (nodes[j].x - nodes[i].x, nodes[j].y - nodes[i].y);
                if rank(j) < rank(i) {
                    let width = (widths[i] + widths[j]) / 2.0;
                    zoom = zoom.max(apart(width, dx, NAME_HEIGHT, dy));
                }
                if dy > 0.0 {
                    let width = (widths[i] + SYMBOL) / 2.0;
                    zoom = zoom.max(apart(width, dx, SYMBOL_AND_NAME, dy));
                }
            }
            for label in networks {
                // The part of the distance that grows with the zoom, and the part that does not.
                let (dx, dy) = (label.x - nodes[i].x, label.y - nodes[i].y);
                let label_width = label_width(&label.name);
                let (across, down) = (label.away.0, label.away.1 - BELOW_SYMBOL);
                let free_across = free_from((widths[i] + label_width) / 2.0, dx, across);
                zoom = zoom.max(free_across.min(free_from(NAME_HEIGHT, dy, down)));
            }
            zoom
        })
        .collect();
    for (node, zoom) in nodes.iter_mut().zip(zooms) {
        node.name_zoom = zoom;
    }
}

/// The nearest place for the name of a network in the direction of `angle` that covers neither a
/// symbol on the last ring nor the name below it.
fn away_from_the_ring(angle: f64, width: f64) -> (f64, f64) {
    let (dx, dy) = (angle.cos(), angle.sin());
    let below = BELOW_SYMBOL + NAME_HEIGHT;
    let above = (SYMBOL + NAME_HEIGHT) / 2.0;
    let height = if dy > 0.0 { below } else { above };
    let across = (USUAL_NAME + width) / 2.0;
    let distance = (across / dx.abs()).min(height / dy.abs());
    (dx * distance, dy * distance)
}

/// From which zoom on `grows * zoom + fixed` is at least `size` away from zero, and stays there.
fn free_from(size: f64, grows: f64, fixed: f64) -> f64 {
    if grows.abs() < 1e-6 {
        // The names below a ring touch exactly, so a rounding error is no overlap.
        return if fixed.abs() >= size - 1e-6 {
            0.0
        } else {
            f64::INFINITY
        };
    }
    ((size * grows.signum() - fixed) / grows).max(0.0)
}

pub fn layout(view: &View, show_offline: bool) -> Graph {
    let mut networks: Vec<&crate::presenter::NetworkView> = view.networks.iter().collect();
    networks.sort_by_key(|r| r.name.to_lowercase());
    let mut placed = std::collections::BTreeSet::new();
    let mut by_network: Vec<(&str, Vec<u64>)> = Vec::new();
    for network in &networks {
        let mut members: Vec<u64> = network
            .peers
            .iter()
            .copied()
            .filter(|rid| !placed.contains(rid))
            .filter(|rid| {
                view.peer(*rid)
                    .is_some_and(|p| show_offline || ring_radius(p.state).is_some())
            })
            .collect();
        members.sort_by_key(|rid| {
            view.peer(*rid)
                .map(|p| p.name.to_lowercase())
                .unwrap_or_default()
        });
        placed.extend(members.iter().copied());
        if !members.is_empty() {
            by_network.push((network.name.as_str(), members));
        }
    }
    let visible_count: usize = by_network.iter().map(|(_, m)| m.len()).sum();
    let available = 2.0 * PI - SECTOR_GAP * by_network.len() as f64;
    let angles: Vec<f64> = by_network
        .iter()
        .map(|(_, m)| {
            if visible_count == 0 {
                available / by_network.len().max(1) as f64
            } else {
                (available * m.len() as f64 / visible_count as f64).max(MIN_SECTOR)
            }
        })
        .collect();
    let sum: f64 = angles.iter().sum();
    let factor = if sum > available && sum > 0.0 {
        available / sum
    } else {
        1.0
    };
    let mut graph = Graph::default();
    let mut start = -PI / 2.0;
    let mut labels: Vec<(&str, f64)> = Vec::new();
    let mut outermost = OFFLINE_RADIUS;
    for ((name, members), angle) in by_network.iter().zip(angles) {
        let angle = angle * factor;
        let mid = start + angle / 2.0;
        labels.push((name, mid));
        let step = angle / members.len() as f64;
        for (i, rid) in members.iter().enumerate() {
            let Some(peer) = view.peer(*rid) else {
                continue;
            };
            let ring = ring_radius(peer.state).unwrap_or(OFFLINE_RADIUS);
            let rings = ((NODE_SPACING / (step * ring)).ceil() as usize).clamp(1, MAX_RINGS);
            let radius = ring + (i % rings) as f64 * RING_STEP;
            outermost = outermost.max(radius);
            let theta = start + step * (i as f64 + 0.5);
            let (x, y) = (CENTER + radius * theta.cos(), CENTER + radius * theta.sin());
            match peer.state {
                PeerDisplayState::Relay => {
                    dashed_path(CENTER, CENTER, x, y, 6.0, 4.0, &mut graph.relay_edges);
                }
                PeerDisplayState::DirectTcp | PeerDisplayState::DirectEnet => {
                    let _ = write!(
                        graph.direct_edges,
                        "M{CENTER:.1} {CENTER:.1} L{x:.1} {y:.1} "
                    );
                }
                _ => {}
            }
            graph.nodes.push(GraphNode {
                rid: *rid,
                name: peer.name.clone(),
                x,
                y,
                state: peer.state,
                other_networks: peer.networks.len().saturating_sub(1),
                dimmed: ring_radius(peer.state).is_none(),
                name_zoom: 0.0,
            });
        }
        start += angle + SECTOR_GAP;
    }
    graph.extent = outermost;
    graph.networks = labels
        .into_iter()
        .map(|(name, middle)| NetworkLabel {
            name: name.to_string(),
            x: CENTER + outermost * middle.cos(),
            y: CENTER + outermost * middle.sin(),
            away: away_from_the_ring(middle, label_width(name)),
        })
        .collect();
    place_names(&mut graph.nodes, &graph.networks);
    graph
}
