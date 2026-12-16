//! Where every control of the own-server window stands, in pixels of the
//! monitor the window is on. The window measures its texts and asks for a
//! plan; a control that is not in the plan is hidden. Sizes below are for
//! 96 dots per inch and grow with the monitor's scale.

use super::screen::Button;

/// Width of the window's contents at 96 dots per inch.
pub(crate) const CLIENT_WIDTH: i32 = 520;
const MARGIN: i32 = 16;
/// Between two rows of one section.
const ROW_GAP: i32 = 10;
/// Between two controls side by side.
const COLUMN_GAP: i32 = 8;
const PORT_WIDTH: i32 = 104;
const BUTTON_WIDTH: i32 = 96;
/// Text to button edge, both sides together.
const BUTTON_PADDING: i32 = 28;
/// Text to the edge of a radio button or check box, with its mark.
const MARK_PADDING: i32 = 28;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Rect {
    pub(crate) x: i32,
    pub(crate) y: i32,
    pub(crate) width: i32,
    pub(crate) height: i32,
}

/// Where a hidden control waits.
pub(crate) const NOWHERE: Rect = Rect {
    x: 0,
    y: 0,
    width: 0,
    height: 0,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Slot {
    HostLabel,
    Host,
    PortLabel,
    Port,
    UserLabel,
    User,
    AuthLabel,
    AuthPassword,
    AuthKey,
    PasswordLabel,
    Password,
    KeyLabel,
    KeyPath,
    KeyBrowse,
    PassphraseLabel,
    Passphrase,
    TcpOnly,
    Stage(usize),
    Status,
    FingerprintLabel,
    Fingerprint,
    HashLabel,
    Hash,
    Divider,
    DevicesTitle,
    DeviceIdLabel,
    DeviceId,
    DeviceNameLabel,
    DeviceName,
    Button(Button),
}

/// What is on the window now.
#[derive(Clone, Debug)]
pub(crate) struct Contents {
    /// The SSH form; otherwise the stages of a run.
    pub(crate) form: bool,
    pub(crate) key_mode: bool,
    /// The password of `sudo`, asked during a run.
    pub(crate) sudo: bool,
    pub(crate) fingerprint: bool,
    pub(crate) hash: bool,
    /// The run's or the form's own buttons, and those for the devices of an
    /// installed server, with their text widths.
    pub(crate) buttons: Vec<(Button, i32)>,
    pub(crate) device_buttons: Vec<(Button, i32)>,
}

/// Measured with the window's font.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Measures {
    pub(crate) dpi: i32,
    /// Height of one line of text.
    pub(crate) line: i32,
    /// Height of the status text wrapped to `inner(dpi)`.
    pub(crate) status: i32,
    pub(crate) key_browse: i32,
    pub(crate) auth_password: i32,
    pub(crate) auth_key: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Plan {
    pub(crate) slots: Vec<(Slot, Rect)>,
    pub(crate) height: i32,
}

impl Plan {
    pub(crate) fn rect(&self, slot: Slot) -> Option<Rect> {
        self.slots
            .iter()
            .find(|(candidate, _)| *candidate == slot)
            .map(|(_, rect)| *rect)
    }
}

pub(crate) fn scaled(value: i32, dpi: i32) -> i32 {
    (value * dpi + 48) / 96
}

/// Width between the margins.
pub(crate) fn inner(dpi: i32) -> i32 {
    scaled(CLIENT_WIDTH, dpi) - 2 * scaled(MARGIN, dpi)
}

struct Flow {
    measures: Measures,
    slots: Vec<(Slot, Rect)>,
    y: i32,
}

impl Flow {
    fn px(&self, value: i32) -> i32 {
        scaled(value, self.measures.dpi)
    }

    fn inner(&self) -> i32 {
        inner(self.measures.dpi)
    }

    fn edit(&self) -> i32 {
        // An edit control starts its text three pixels below its edge at
        // every scale; a scaled height would leave the text too high.
        self.measures.line + 9
    }

    /// `x` is counted from the left margin.
    fn put(&mut self, slot: Slot, x: i32, y: i32, width: i32, height: i32) {
        let rect = Rect {
            x: self.px(MARGIN) + x,
            y,
            width,
            height,
        };
        self.slots.push((slot, rect));
    }

    /// A caption and its field; `self.y` stays at the row's top.
    fn field(&mut self, caption: Slot, field: Slot, x: i32, width: i32) {
        let top = self.y;
        self.put(caption, x, top, width, self.measures.line);
        self.put(field, x, self.field_top(), width, self.edit());
    }

    fn field_top(&self) -> i32 {
        self.y + self.measures.line + self.px(4)
    }

    fn end_field_row(&mut self) {
        self.y = self.field_top() + self.edit() + self.px(ROW_GAP);
    }

    fn line(&mut self, slot: Slot, height: i32) {
        let (top, width) = (self.y, self.inner());
        self.put(slot, 0, top, width, height);
        self.y += height;
    }

    fn gap(&mut self, value: i32) {
        self.y += self.px(value);
    }

    fn connection(&mut self, key_mode: bool) {
        let (inner, port, gap) = (self.inner(), self.px(PORT_WIDTH), self.px(COLUMN_GAP));
        self.field(Slot::HostLabel, Slot::Host, 0, inner - port - gap);
        self.field(Slot::PortLabel, Slot::Port, inner - port, port);
        self.end_field_row();

        let half = (inner - gap) / 2;
        self.field(Slot::UserLabel, Slot::User, 0, half);
        let (top, line) = (self.y, self.measures.line);
        self.put(Slot::AuthLabel, half + gap, top, half, line);
        let (mark, field) = (self.px(MARK_PADDING), self.field_top());
        let (password, key) = (self.measures.auth_password, self.measures.auth_key);
        let edit = self.edit();
        self.put(Slot::AuthPassword, half + gap, field, password + mark, edit);
        self.put(
            Slot::AuthKey,
            half + 2 * gap + password + mark,
            field,
            key + mark,
            edit,
        );
        self.end_field_row();

        if key_mode {
            let browse = self.measures.key_browse + self.px(BUTTON_PADDING);
            self.field(Slot::KeyLabel, Slot::KeyPath, 0, inner - browse - gap);
            self.put(
                Slot::KeyBrowse,
                inner - browse,
                self.field_top(),
                browse,
                edit,
            );
            self.end_field_row();
            self.field(Slot::PassphraseLabel, Slot::Passphrase, 0, inner);
        } else {
            self.field(Slot::PasswordLabel, Slot::Password, 0, inner);
        }
        self.end_field_row();
        let height = self.edit();
        self.line(Slot::TcpOnly, height);
        self.gap(ROW_GAP);
    }

    fn progress(&mut self, contents: &Contents) {
        for index in 0..5 {
            let height = self.measures.line;
            self.line(Slot::Stage(index), height);
            self.gap(6);
        }
        self.gap(ROW_GAP);
        if contents.fingerprint {
            let inner = self.inner();
            self.field(Slot::FingerprintLabel, Slot::Fingerprint, 0, inner);
            self.end_field_row();
        }
        if contents.sudo {
            let inner = self.inner();
            self.field(Slot::PasswordLabel, Slot::Password, 0, inner);
            self.end_field_row();
        }
        if contents.hash {
            let inner = self.inner();
            self.field(Slot::HashLabel, Slot::Hash, 0, inner);
            self.end_field_row();
        }
    }

    /// Two lines are always kept, so a short message does not move the
    /// buttons under it.
    fn status(&mut self) {
        let height = self.measures.status.max(2 * self.measures.line);
        self.line(Slot::Status, height);
        self.gap(ROW_GAP);
    }

    fn button_rows(&self, buttons: &[(Button, i32)]) -> Vec<Vec<(Button, i32)>> {
        let (inner, gap) = (self.inner(), self.px(COLUMN_GAP));
        let mut rows: Vec<Vec<(Button, i32)>> = Vec::new();
        let mut used = inner;
        for (button, text) in buttons {
            let width = (text + self.px(BUTTON_PADDING)).clamp(self.px(BUTTON_WIDTH), inner);
            if rows.is_empty() || used + gap + width > inner {
                rows.push(Vec::new());
                used = width;
            } else {
                used += gap + width;
            }
            if let Some(row) = rows.last_mut() {
                row.push((*button, width));
            }
        }
        rows
    }

    fn buttons(&mut self, buttons: &[(Button, i32)], right: bool) {
        let gap = self.px(COLUMN_GAP);
        let height = self.measures.line + self.px(15);
        for row in self.button_rows(buttons) {
            let total: i32 = row.iter().map(|(_, width)| width + gap).sum::<i32>() - gap;
            let mut x = if right { self.inner() - total } else { 0 };
            let top = self.y;
            for (button, width) in row {
                self.put(Slot::Button(button), x, top, width, height);
                x += width + gap;
            }
            self.y += height + gap;
        }
        if !buttons.is_empty() {
            self.y -= gap;
        }
    }

    fn devices(&mut self, buttons: &[(Button, i32)]) {
        self.gap(MARGIN);
        self.line(Slot::Divider, ETCHED);
        self.gap(ROW_GAP);
        let (inner, line) = (self.inner(), self.measures.line);
        self.line(Slot::DevicesTitle, line);
        self.gap(ROW_GAP);
        self.field(Slot::DeviceIdLabel, Slot::DeviceId, 0, inner);
        self.end_field_row();
        self.field(Slot::DeviceNameLabel, Slot::DeviceName, 0, inner);
        self.end_field_row();
        self.gap(2);
        self.buttons(buttons, false);
    }
}

/// The system draws an etched line two pixels high at every scale and leaves
/// the rest of the control unpainted: earlier text would show through.
const ETCHED: i32 = 2;

pub(crate) fn plan(contents: &Contents, measures: Measures) -> Plan {
    let mut flow = Flow {
        measures,
        slots: Vec::new(),
        y: scaled(MARGIN, measures.dpi),
    };
    if contents.form {
        flow.connection(contents.key_mode);
    } else {
        flow.progress(contents);
    }
    flow.status();
    flow.buttons(&contents.buttons, true);
    if contents.form {
        flow.devices(&contents.device_buttons);
    }
    flow.gap(MARGIN);
    Plan {
        height: flow.y,
        slots: flow.slots,
    }
}

/// The scroll position that shows `top..bottom` of `content` on `page`.
pub(crate) fn scroll_to(current: i32, page: i32, content: i32, top: i32, bottom: i32) -> i32 {
    let target = if top < current {
        top
    } else if bottom > current + page {
        bottom - page
    } else {
        current
    };
    target.clamp(0, (content - page).max(0))
}

/// The window's outer rectangle `(x, y, width, height)` inside the work area
/// `(left, top, right, bottom)`: cut to its height and moved back into it.
pub(crate) fn within(
    work: (i32, i32, i32, i32),
    wanted: (i32, i32, i32, i32),
) -> (i32, i32, i32, i32) {
    let (left, top, right, bottom) = work;
    let width = wanted.2.min(right - left);
    let height = wanted.3.min(bottom - top);
    let x = wanted.0.clamp(left, right - width);
    let y = wanted.1.clamp(top, bottom - height);
    (x, y, width, height)
}
