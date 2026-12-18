//! Small line drawings of each kind of device, drawn in the colour of the host's state.

use eframe::egui::{Color32, CornerRadius, Painter, Pos2, Rect, Stroke, StrokeKind, pos2, vec2};

use crate::kinds::Kind;

/// Draws the kind in a square; false if there is no drawing for it
pub fn paint(painter: &Painter, rect: Rect, kind: Kind, colour: Color32) -> bool {
    // a 16 by 16 grid, scaled to the square
    let size = rect.width().min(rect.height());
    let unit = size / 16.0;
    let origin = rect.center() - vec2(size, size) / 2.0;
    let at = |x: f32, y: f32| -> Pos2 { origin + vec2(x, y) * unit };
    let area = |x0: f32, y0: f32, x1: f32, y1: f32| Rect::from_min_max(at(x0, y0), at(x1, y1));
    let stroke = Stroke::new((1.4 * unit).max(1.0), colour);
    let outline = |r: Rect, radius: f32| painter.rect_stroke(r, CornerRadius::same((radius * unit) as u8), stroke, StrokeKind::Middle);
    let fill = |r: Rect, radius: f32| painter.rect_filled(r, CornerRadius::same((radius * unit) as u8), colour);
    let line = |a: (f32, f32), b: (f32, f32)| painter.line_segment([at(a.0, a.1), at(b.0, b.1)], stroke);
    let dot = |x: f32, y: f32, r: f32| painter.circle_filled(at(x, y), r * unit, colour);
    let ring = |x: f32, y: f32, r: f32| painter.circle_stroke(at(x, y), r * unit, stroke);
    match kind {
        Kind::Unknown => return false,
        Kind::Computer => {
            outline(area(1.5, 2.0, 14.5, 11.0), 1.5);
            line((8.0, 11.0), (8.0, 13.5));
            line((5.0, 14.0), (11.0, 14.0));
        }
        Kind::Laptop => {
            outline(area(3.0, 3.0, 13.0, 10.5), 1.2);
            line((1.0, 13.0), (15.0, 13.0));
            line((3.0, 10.5), (1.0, 13.0));
            line((13.0, 10.5), (15.0, 13.0));
        }
        Kind::Phone => {
            outline(area(4.5, 1.0, 11.5, 15.0), 2.0);
            dot(8.0, 12.6, 0.9);
        }
        Kind::Tablet => {
            outline(area(2.5, 1.5, 13.5, 14.5), 2.0);
            dot(8.0, 12.4, 0.9);
        }
        Kind::Watch => {
            outline(area(4.0, 4.0, 12.0, 12.0), 2.5);
            fill(area(5.5, 0.5, 10.5, 4.0), 0.5);
            fill(area(5.5, 12.0, 10.5, 15.5), 0.5);
        }
        Kind::Tv => {
            outline(area(1.0, 2.5, 15.0, 12.0), 1.2);
            line((4.0, 14.5), (12.0, 14.5));
            line((8.0, 12.0), (8.0, 14.5));
        }
        Kind::Speaker => {
            outline(area(3.5, 1.0, 12.5, 15.0), 2.0);
            ring(8.0, 10.0, 2.6);
            dot(8.0, 4.5, 1.0);
        }
        Kind::Console => {
            outline(area(1.0, 4.5, 15.0, 12.5), 4.0);
            line((3.5, 8.5), (6.5, 8.5));
            line((5.0, 7.0), (5.0, 10.0));
            dot(10.5, 7.5, 0.9);
            dot(12.2, 9.5, 0.9);
        }
        Kind::Printer => {
            outline(area(4.0, 1.5, 12.0, 6.0), 0.5);
            outline(area(1.5, 6.0, 14.5, 12.0), 1.5);
            fill(area(4.5, 10.5, 11.5, 14.5), 0.5);
        }
        Kind::Camera => {
            outline(area(1.0, 4.0, 15.0, 13.0), 2.0);
            ring(8.0, 8.5, 2.8);
            fill(area(3.0, 2.0, 6.5, 4.0), 0.5);
        }
        Kind::Router => {
            outline(area(1.0, 8.0, 15.0, 13.5), 1.5);
            line((4.0, 8.0), (2.5, 2.0));
            line((12.0, 8.0), (13.5, 2.0));
            dot(4.5, 10.8, 0.8);
            dot(7.0, 10.8, 0.8);
        }
        Kind::Switch => {
            outline(area(0.5, 4.5, 15.5, 11.5), 1.2);
            for x in [3.0, 5.5, 8.0, 10.5, 13.0] {
                fill(area(x - 0.8, 7.0, x + 0.8, 9.0), 0.0);
            }
        }
        Kind::AccessPoint => {
            dot(8.0, 12.5, 1.6);
            painter.add(arc(at(8.0, 12.5), 5.0 * unit, stroke));
            painter.add(arc(at(8.0, 12.5), 9.0 * unit, stroke));
        }
        Kind::Server => {
            outline(area(2.5, 1.0, 13.5, 15.0), 1.2);
            line((2.5, 5.7), (13.5, 5.7));
            line((2.5, 10.3), (13.5, 10.3));
            dot(5.0, 3.4, 0.8);
            dot(5.0, 8.0, 0.8);
            dot(5.0, 12.6, 0.8);
        }
        Kind::Storage => {
            for (y0, y1) in [(1.5, 5.5), (6.0, 10.0), (10.5, 14.5)] {
                outline(area(1.5, y0, 14.5, y1), 1.0);
                dot(12.0, (y0 + y1) / 2.0, 0.7);
            }
        }
        Kind::SmartHome => {
            // a house
            line((1.5, 8.0), (8.0, 2.0));
            line((8.0, 2.0), (14.5, 8.0));
            outline(area(3.5, 7.0, 12.5, 14.5), 0.8);
            dot(8.0, 10.8, 1.3);
        }
    }
    true
}

/// The upper part of a circle, as Wi-Fi is drawn
fn arc(centre: Pos2, radius: f32, stroke: Stroke) -> eframe::egui::Shape {
    let points = (0..=12)
        .map(|i| {
            let angle = std::f32::consts::PI * (1.25 + 0.5 * i as f32 / 12.0);
            pos2(centre.x + radius * angle.cos(), centre.y + radius * angle.sin())
        })
        .collect();
    eframe::egui::Shape::line(points, stroke)
}
