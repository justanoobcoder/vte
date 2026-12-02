//! Parser for implementing virtual terminal emulators
//!
//! [`Parser`] is implemented according to [Paul Williams' ANSI parser state
//! machine]. The state machine doesn't assign meaning to the parsed data and is
//! thus not itself sufficient for writing a terminal emulator. Instead, it is
//! expected that an implementation of [`Perform`] is provided which does
//! something useful with the parsed data. The [`Parser`] handles the book
//! keeping, and the [`Perform`] gets to simply handle actions.
//!
//! # Examples
//!
//! For an example of using the [`Parser`] please see the examples folder. The
//! example included there simply logs all the actions [`Perform`] does. One
//! quick way to see it in action is to pipe `printf` into it
//!
//! ```sh
//! printf '\x1b[31mExample' | cargo run --example parselog
//! ```
//!
//! # Differences from original state machine description
//!
//! * UTF-8 Support for Input
//! * OSC Strings can be terminated by 0x07
//! * C1 controls are executed when they arrive as raw bytes, but escape
//!   sequences are 7-bit only
//!
//! [`Parser`]: struct.Parser.html
//! [`Perform`]: trait.Perform.html
//! [Paul Williams' ANSI parser state machine]: https://vt100.net/emu/dec_ansi_parser
#![deny(clippy::all, clippy::if_not_else, clippy::enum_glob_use)]
#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(docsrs, feature(doc_cfg))]

use core::str;

#[cfg(not(feature = "std"))]
use arrayvec::ArrayVec;

mod params;

pub use params::{Params, ParamsIter};

const MAX_INTERMEDIATES: usize = 2;
const MAX_OSC_PARAMS: usize = 16;
const MAX_OSC_RAW: usize = 1024;

/// Parser for raw _VTE_ protocol which delegates actions to a [`Perform`]
///
/// [`Perform`]: trait.Perform.html
///
/// Generic over the value for the size of the raw Operating System Command
/// buffer. Only used when the `std` feature is not enabled.
#[derive(Default)]
pub struct Parser<const OSC_RAW_BUF_SIZE: usize = MAX_OSC_RAW> {
    state: State,
    intermediates: [u8; MAX_INTERMEDIATES],
    intermediate_idx: usize,
    params: Params,
    param: u16,
    #[cfg(not(feature = "std"))]
    osc_raw: ArrayVec<u8, OSC_RAW_BUF_SIZE>,
    #[cfg(feature = "std")]
    osc_raw: Vec<u8>,
    osc_params: [(usize, usize); MAX_OSC_PARAMS],
    osc_num_params: usize,
    ignoring: bool,
    partial_utf8: [u8; 4],
    partial_utf8_len: usize,
}

impl Parser {
    /// Create a new Parser
    pub fn new() -> Parser {
        Default::default()
    }
}

impl<const OSC_RAW_BUF_SIZE: usize> Parser<OSC_RAW_BUF_SIZE> {
    /// Create a new Parser with a custom size for the Operating System Command
    /// buffer.
    ///
    /// Call with a const-generic param on `Parser`, like:
    ///
    /// ```rust
    /// let mut p = vte::Parser::<64>::new_with_size();
    /// ```
    #[cfg(not(feature = "std"))]
    pub fn new_with_size() -> Parser<OSC_RAW_BUF_SIZE> {
        Default::default()
    }

    #[inline]
    fn intermediates(&self) -> &[u8] {
        &self.intermediates[..self.intermediate_idx]
    }

    /// Advance the parser state.
    ///
    /// Requires a [`Perform`] implementation to handle the triggered actions.
    ///
    /// [`Perform`]: trait.Perform.html
    #[inline]
    pub fn advance<P: Perform>(&mut self, performer: &mut P, bytes: &[u8]) {
        let mut i = 0;

        // Handle partial codepoints from previous calls to `advance`.
        if self.partial_utf8_len != 0 {
            i += self.advance_partial_utf8(performer, bytes);
        }

        while i != bytes.len() {
            match self.state {
                State::Ground => i += self.advance_ground(performer, &bytes[i..]),
                State::CsiEntry | State::CsiParam => {
                    i += self.advance_csi_params(performer, &bytes[i..])
                },
                State::DcsPassthrough => i += self.advance_dcs_data(performer, &bytes[i..]),
                State::OscString => i += self.advance_osc_data(performer, &bytes[i..]),
                _ => {
                    // Inlining it results in worse codegen.
                    let byte = bytes[i];
                    self.change_state(performer, byte);
                    i += 1;
                },
            }
        }
    }

    /// Whether the parser is currently not parsing any special sequences.
    ///
    /// This is `true` when the parser is not currently in any escape sequence,
    /// nor is the parser currently in the middle of a UTF-8 sequence.
    #[inline]
    pub fn is_idle(&self) -> bool {
        self.state == State::Ground && self.partial_utf8_len == 0
    }

    #[inline(always)]
    fn change_state<P: Perform>(&mut self, performer: &mut P, byte: u8) {
        match self.state {
            State::CsiEntry => self.advance_csi_entry(performer, byte),
            State::CsiIgnore => self.advance_csi_ignore(performer, byte),
            State::CsiIntermediate => self.advance_csi_intermediate(performer, byte),
            State::CsiParam => self.advance_csi_param(performer, byte),
            State::DcsEntry => self.advance_dcs_entry(performer, byte),
            State::DcsIgnore => self.anywhere(performer, byte),
            State::DcsIntermediate => self.advance_dcs_intermediate(performer, byte),
            State::DcsParam => self.advance_dcs_param(performer, byte),
            State::DcsPassthrough => self.advance_dcs_passthrough(performer, byte),
            State::Escape => self.advance_esc(performer, byte),
            State::EscapeIntermediate => self.advance_esc_intermediate(performer, byte),
            State::OscString => self.advance_osc_string(performer, byte),
            State::SosPmApcString => self.anywhere(performer, byte),
            State::Ground => unreachable!(),
        }
    }

    /// Advance through the parameters and final byte of a CSI sequence.
    ///
    /// Digits, separators and the final byte, which make up nearly every CSI
    /// sequence, are handled in one loop instead of one state change per
    /// byte. The first other byte goes through the state machine and ends
    /// the loop. Returns the number of bytes consumed.
    #[inline]
    fn advance_csi_params<P: Perform>(&mut self, performer: &mut P, bytes: &[u8]) -> usize {
        for (i, &byte) in bytes.iter().enumerate() {
            match byte {
                0x30..=0x39 => self.action_paramnext(byte),
                0x3A => self.action_subparam(),
                0x3B => self.action_param(),
                0x40..=0x7E => {
                    self.action_csi_dispatch(performer, byte);
                    return i + 1;
                },
                _ => {
                    self.change_state(performer, byte);
                    return i + 1;
                },
            }
            self.state = State::CsiParam;
        }
        bytes.len()
    }

    /// Advance through the data of a device control string, passing each run
    /// of it to [`Perform::put_slice`] at once. Returns the number of bytes
    /// consumed.
    #[inline]
    fn advance_dcs_data<P: Perform>(&mut self, performer: &mut P, bytes: &[u8]) -> usize {
        // The bytes `advance_dcs_passthrough` puts.
        let run = leading_run(bytes, |b| matches!(b, 0x00..=0x17 | 0x19 | 0x1C..=0x7E));
        if run == 0 {
            self.advance_dcs_passthrough(performer, bytes[0]);
            return 1;
        }
        performer.put_slice(&bytes[..run]);
        run
    }

    /// Advance through an OSC string, copying each run of it between
    /// separators and controls at once. Returns the number of bytes consumed.
    #[inline]
    fn advance_osc_data<P: Perform>(&mut self, performer: &mut P, bytes: &[u8]) -> usize {
        // The bytes `advance_osc_string` stores, except separators.
        let run = leading_run(bytes, |b| b >= 0x20 && b != b';');
        if run == 0 {
            self.advance_osc_string(performer, bytes[0]);
            return 1;
        }
        self.action_osc_put_slice(&bytes[..run]);
        run
    }

    #[inline(always)]
    fn advance_csi_entry<P: Perform>(&mut self, performer: &mut P, byte: u8) {
        match byte {
            0x00..=0x17 | 0x19 | 0x1C..=0x1F => performer.execute(byte),
            0x20..=0x2F => {
                self.action_collect(byte);
                self.state = State::CsiIntermediate
            },
            0x30..=0x39 => {
                self.action_paramnext(byte);
                self.state = State::CsiParam
            },
            0x3A => {
                self.action_subparam();
                self.state = State::CsiParam
            },
            0x3B => {
                self.action_param();
                self.state = State::CsiParam
            },
            0x3C..=0x3F => {
                self.action_collect(byte);
                self.state = State::CsiParam
            },
            0x40..=0x7E => self.action_csi_dispatch(performer, byte),
            _ => self.anywhere(performer, byte),
        }
    }

    #[inline(always)]
    fn advance_csi_ignore<P: Perform>(&mut self, performer: &mut P, byte: u8) {
        match byte {
            0x00..=0x17 | 0x19 | 0x1C..=0x1F => performer.execute(byte),
            0x20..=0x3F => (),
            0x40..=0x7E => self.state = State::Ground,
            0x7F => (),
            _ => self.anywhere(performer, byte),
        }
    }

    #[inline(always)]
    fn advance_csi_intermediate<P: Perform>(&mut self, performer: &mut P, byte: u8) {
        match byte {
            0x00..=0x17 | 0x19 | 0x1C..=0x1F => performer.execute(byte),
            0x20..=0x2F => self.action_collect(byte),
            0x30..=0x3F => self.state = State::CsiIgnore,
            0x40..=0x7E => self.action_csi_dispatch(performer, byte),
            _ => self.anywhere(performer, byte),
        }
    }

    #[inline(always)]
    fn advance_csi_param<P: Perform>(&mut self, performer: &mut P, byte: u8) {
        match byte {
            0x00..=0x17 | 0x19 | 0x1C..=0x1F => performer.execute(byte),
            0x20..=0x2F => {
                self.action_collect(byte);
                self.state = State::CsiIntermediate
            },
            0x30..=0x39 => self.action_paramnext(byte),
            0x3A => self.action_subparam(),
            0x3B => self.action_param(),
            0x3C..=0x3F => self.state = State::CsiIgnore,
            0x40..=0x7E => self.action_csi_dispatch(performer, byte),
            0x7F => (),
            _ => self.anywhere(performer, byte),
        }
    }

    #[inline(always)]
    fn advance_dcs_entry<P: Perform>(&mut self, performer: &mut P, byte: u8) {
        match byte {
            0x00..=0x17 | 0x19 | 0x1C..=0x1F => (),
            0x20..=0x2F => {
                self.action_collect(byte);
                self.state = State::DcsIntermediate
            },
            0x30..=0x39 => {
                self.action_paramnext(byte);
                self.state = State::DcsParam
            },
            0x3A => {
                self.action_subparam();
                self.state = State::DcsParam
            },
            0x3B => {
                self.action_param();
                self.state = State::DcsParam
            },
            0x3C..=0x3F => {
                self.action_collect(byte);
                self.state = State::DcsParam
            },
            0x40..=0x7E => self.action_hook(performer, byte),
            0x7F => (),
            _ => self.anywhere(performer, byte),
        }
    }

    #[inline(always)]
    fn advance_dcs_intermediate<P: Perform>(&mut self, performer: &mut P, byte: u8) {
        match byte {
            0x00..=0x17 | 0x19 | 0x1C..=0x1F => (),
            0x20..=0x2F => self.action_collect(byte),
            0x30..=0x3F => self.state = State::DcsIgnore,
            0x40..=0x7E => self.action_hook(performer, byte),
            0x7F => (),
            _ => self.anywhere(performer, byte),
        }
    }

    #[inline(always)]
    fn advance_dcs_param<P: Perform>(&mut self, performer: &mut P, byte: u8) {
        match byte {
            0x00..=0x17 | 0x19 | 0x1C..=0x1F => (),
            0x20..=0x2F => {
                self.action_collect(byte);
                self.state = State::DcsIntermediate
            },
            0x30..=0x39 => self.action_paramnext(byte),
            0x3A => self.action_subparam(),
            0x3B => self.action_param(),
            0x3C..=0x3F => self.state = State::DcsIgnore,
            0x40..=0x7E => self.action_hook(performer, byte),
            0x7F => (),
            _ => self.anywhere(performer, byte),
        }
    }

    #[inline(always)]
    fn advance_dcs_passthrough<P: Perform>(&mut self, performer: &mut P, byte: u8) {
        match byte {
            0x00..=0x17 | 0x19 | 0x1C..=0x7E => performer.put(byte),
            0x18 | 0x1A => {
                performer.unhook();
                performer.execute(byte);
                self.state = State::Ground
            },
            0x1B => {
                performer.unhook();
                self.reset_params();
                self.state = State::Escape
            },
            0x7F => (),
            0x9C => {
                performer.unhook();
                self.state = State::Ground
            },
            _ => (),
        }
    }

    #[inline(always)]
    fn advance_esc<P: Perform>(&mut self, performer: &mut P, byte: u8) {
        match byte {
            0x00..=0x17 | 0x19 | 0x1C..=0x1F => performer.execute(byte),
            0x20..=0x2F => {
                self.action_collect(byte);
                self.state = State::EscapeIntermediate
            },
            0x30..=0x4F => {
                performer.esc_dispatch(self.intermediates(), self.ignoring, byte);
                self.state = State::Ground
            },
            0x50 => {
                self.reset_params();
                self.state = State::DcsEntry
            },
            0x51..=0x57 => {
                performer.esc_dispatch(self.intermediates(), self.ignoring, byte);
                self.state = State::Ground
            },
            0x58 => self.state = State::SosPmApcString,
            0x59..=0x5A => {
                performer.esc_dispatch(self.intermediates(), self.ignoring, byte);
                self.state = State::Ground
            },
            0x5B => {
                self.reset_params();
                self.state = State::CsiEntry
            },
            0x5C => {
                performer.esc_dispatch(self.intermediates(), self.ignoring, byte);
                self.state = State::Ground
            },
            0x5D => {
                self.osc_raw.clear();
                self.osc_num_params = 0;
                self.state = State::OscString
            },
            0x5E..=0x5F => self.state = State::SosPmApcString,
            0x60..=0x7E => {
                performer.esc_dispatch(self.intermediates(), self.ignoring, byte);
                self.state = State::Ground
            },
            // Anywhere.
            0x18 | 0x1A => {
                performer.execute(byte);
                self.state = State::Ground
            },
            0x1B => (),
            _ => (),
        }
    }

    #[inline(always)]
    fn advance_esc_intermediate<P: Perform>(&mut self, performer: &mut P, byte: u8) {
        match byte {
            0x00..=0x17 | 0x19 | 0x1C..=0x1F => performer.execute(byte),
            0x20..=0x2F => self.action_collect(byte),
            0x30..=0x7E => {
                performer.esc_dispatch(self.intermediates(), self.ignoring, byte);
                self.state = State::Ground
            },
            0x7F => (),
            _ => self.anywhere(performer, byte),
        }
    }

    #[inline(always)]
    fn advance_osc_string<P: Perform>(&mut self, performer: &mut P, byte: u8) {
        match byte {
            0x00..=0x06 | 0x08..=0x17 | 0x19 | 0x1C..=0x1F => (),
            0x07 => {
                self.osc_end(performer, byte);
                self.state = State::Ground
            },
            0x18 | 0x1A => {
                // CAN and SUB abandon the string instead of dispatching it.
                self.osc_raw.clear();
                self.osc_num_params = 0;
                performer.execute(byte);
                self.state = State::Ground
            },
            0x1B => {
                self.osc_end(performer, byte);
                self.reset_params();
                self.state = State::Escape
            },
            0x3B => {
                #[cfg(not(feature = "std"))]
                {
                    if self.osc_raw.is_full() {
                        return;
                    }
                }
                // The last param keeps the rest of the string, separators
                // included, so that text with many `;` isn't cut short.
                if self.osc_num_params == MAX_OSC_PARAMS - 1 {
                    self.action_osc_put(byte)
                } else {
                    self.action_osc_put_param()
                }
            },
            _ => self.action_osc_put(byte),
        }
    }

    #[inline(always)]
    fn anywhere<P: Perform>(&mut self, performer: &mut P, byte: u8) {
        match byte {
            0x18 | 0x1A => {
                performer.execute(byte);
                self.state = State::Ground
            },
            0x1B => {
                self.reset_params();
                self.state = State::Escape
            },
            _ => (),
        }
    }

    #[inline]
    fn action_csi_dispatch<P: Perform>(&mut self, performer: &mut P, byte: u8) {
        if self.params.is_full() {
            self.ignoring = true;
        } else {
            self.params.push(self.param);
        }
        performer.csi_dispatch(&self.params, self.intermediates(), self.ignoring, byte as char);

        self.state = State::Ground
    }

    #[inline]
    fn action_hook<P: Perform>(&mut self, performer: &mut P, byte: u8) {
        if self.params.is_full() {
            self.ignoring = true;
        } else {
            self.params.push(self.param);
        }
        performer.hook(&self.params, self.intermediates(), self.ignoring, byte as char);
        self.state = State::DcsPassthrough;
    }

    #[inline]
    fn action_collect(&mut self, byte: u8) {
        if self.intermediate_idx == MAX_INTERMEDIATES {
            self.ignoring = true;
        } else {
            self.intermediates[self.intermediate_idx] = byte;
            self.intermediate_idx += 1;
        }
    }

    /// Advance to the next subparameter.
    #[inline]
    fn action_subparam(&mut self) {
        if self.params.is_full() {
            self.ignoring = true;
        } else {
            self.params.extend(self.param);
            self.param = 0;
        }
    }

    /// Advance to the next parameter.
    #[inline]
    fn action_param(&mut self) {
        if self.params.is_full() {
            self.ignoring = true;
        } else {
            self.params.push(self.param);
            self.param = 0;
        }
    }

    /// Advance inside the parameter without terminating it.
    #[inline]
    fn action_paramnext(&mut self, byte: u8) {
        if self.params.is_full() {
            self.ignoring = true;
        } else {
            // Continue collecting bytes into param.
            self.param = self.param.saturating_mul(10);
            self.param = self.param.saturating_add((byte - b'0') as u16);
        }
    }

    /// Add OSC param separator.
    #[inline]
    fn action_osc_put_param(&mut self) {
        let idx = self.osc_raw.len();

        let param_idx = self.osc_num_params;
        match param_idx {
            // First param is special - 0 to current byte index.
            0 => self.osc_params[param_idx] = (0, idx),

            // All other params depend on previous indexing.
            _ => {
                let prev = self.osc_params[param_idx - 1];
                let begin = prev.1;
                self.osc_params[param_idx] = (begin, idx);
            },
        }

        self.osc_num_params += 1;
    }

    #[inline(always)]
    fn action_osc_put(&mut self, byte: u8) {
        #[cfg(not(feature = "std"))]
        {
            if self.osc_raw.is_full() {
                return;
            }
        }
        self.osc_raw.push(byte);
    }

    #[inline]
    fn action_osc_put_slice(&mut self, bytes: &[u8]) {
        #[cfg(not(feature = "std"))]
        {
            // Like `action_osc_put`, drop what doesn't fit. The slice is cut
            // to the room left, so extending it can't fail.
            let room = self.osc_raw.remaining_capacity();
            let _ = self.osc_raw.try_extend_from_slice(&bytes[..bytes.len().min(room)]);
        }
        #[cfg(feature = "std")]
        self.osc_raw.extend_from_slice(bytes);
    }

    fn osc_end<P: Perform>(&mut self, performer: &mut P, byte: u8) {
        self.action_osc_put_param();
        self.osc_dispatch(performer, byte);
        self.osc_raw.clear();
        self.osc_num_params = 0;
    }

    /// Reset escape sequence parameters and intermediates.
    #[inline]
    fn reset_params(&mut self) {
        self.intermediate_idx = 0;
        self.ignoring = false;
        self.param = 0;

        self.params.clear();
    }

    /// Separate method for osc_dispatch that borrows self as read-only
    ///
    /// The aliasing is needed here for multiple slices into self.osc_raw
    #[inline]
    fn osc_dispatch<P: Perform>(&self, performer: &mut P, byte: u8) {
        let mut slices: [&[u8]; MAX_OSC_PARAMS] = [&[]; MAX_OSC_PARAMS];
        let params = &self.osc_params[..self.osc_num_params];
        for (slice, &(start, end)) in slices.iter_mut().zip(params) {
            *slice = &self.osc_raw[start..end];
        }
        performer.osc_dispatch(&slices[..self.osc_num_params], byte == 0x07);
    }

    /// Advance the parser state from ground.
    ///
    /// The ground state is handled separately since it can only be left using
    /// the escape character (`\x1b`). This allows more efficient parsing by
    /// using SIMD search with [`memchr`].
    #[inline]
    fn advance_ground<P: Perform>(&mut self, performer: &mut P, bytes: &[u8]) -> usize {
        // Find the next escape character.
        let num_bytes = bytes.len();
        let plain_chars = memchr::memchr(0x1B, bytes).unwrap_or(num_bytes);

        // If the next character is ESC, just process it and short-circuit.
        if plain_chars == 0 {
            self.state = State::Escape;
            self.reset_params();
            return 1;
        }

        // Printable ASCII needs no UTF-8 validation. Between the sequences of
        // colored output, it is often all there is up to the escape.
        let mut pos = 0;
        if is_printable_ascii(bytes[0]) {
            pos = printable_ascii_run(&bytes[..plain_chars]);
            // SAFETY: printable ASCII is valid UTF-8.
            performer.print_ascii(unsafe { str::from_utf8_unchecked(&bytes[..pos]) });
            if pos == plain_chars {
                return self.end_ground(plain_chars, num_bytes);
            }
        }

        // Dispatch everything up to the escape. Invalid UTF-8 is skipped in
        // place, so the bytes after it are not searched for ESC again.
        loop {
            let err = match str::from_utf8(&bytes[pos..plain_chars]) {
                Ok(parsed) => {
                    Self::ground_dispatch(performer, parsed);
                    break;
                },
                Err(err) => err,
            };

            // Dispatch all the valid bytes.
            let valid_bytes = pos + err.valid_up_to();
            // SAFETY: `from_utf8` validated the bytes up to `valid_bytes`.
            let parsed = unsafe { str::from_utf8_unchecked(&bytes[pos..valid_bytes]) };
            Self::ground_dispatch(performer, parsed);

            match err.error_len() {
                Some(len) => {
                    // Execute C1 escapes or emit replacement character.
                    if len == 1 && bytes[valid_bytes] <= 0x9F {
                        performer.execute(bytes[valid_bytes]);
                    } else {
                        performer.print('�');
                    }

                    // Continue after the invalid bytes.
                    pos = valid_bytes + len;
                },
                None => {
                    if plain_chars < num_bytes {
                        // Process bytes cut off by escape.
                        performer.print('�');
                        self.state = State::Escape;
                        self.reset_params();
                        return plain_chars + 1;
                    }

                    // Keep the bytes cut off by the buffer end for the next
                    // call. `partial_utf8` is always empty here, since
                    // `advance_partial_utf8` drains it before ground runs.
                    let extra_bytes = num_bytes - valid_bytes;
                    self.partial_utf8[..extra_bytes].copy_from_slice(&bytes[valid_bytes..]);
                    self.partial_utf8_len = extra_bytes;
                    return num_bytes;
                },
            }
        }

        self.end_ground(plain_chars, num_bytes)
    }

    /// Ends a ground segment of `plain_chars` bytes out of `num_bytes`.
    /// Returns the number of bytes consumed.
    #[inline(always)]
    fn end_ground(&mut self, plain_chars: usize, num_bytes: usize) -> usize {
        // If there's another character, it must be escape so process it
        // directly.
        if plain_chars < num_bytes {
            self.state = State::Escape;
            self.reset_params();
            plain_chars + 1
        } else {
            plain_chars
        }
    }

    /// Advance the parser while processing a partial utf8 codepoint.
    #[inline]
    fn advance_partial_utf8<P: Perform>(&mut self, performer: &mut P, bytes: &[u8]) -> usize {
        // Try to copy up to 3 more characters, to ensure the codepoint is
        // complete.
        let old_bytes = self.partial_utf8_len;
        let to_copy = bytes.len().min(self.partial_utf8.len() - old_bytes);
        self.partial_utf8[old_bytes..old_bytes + to_copy].copy_from_slice(&bytes[..to_copy]);
        self.partial_utf8_len += to_copy;

        // Parse the unicode character.
        match str::from_utf8(&self.partial_utf8[..self.partial_utf8_len]) {
            // If the entire buffer is valid, use the first character and
            // continue parsing.
            Ok(parsed) => {
                // SAFETY: `partial_utf8_len` is never 0 here, so `parsed` holds
                // at least one character.
                let c = unsafe { parsed.chars().next().unwrap_unchecked() };
                Self::dispatch_char(performer, c);

                self.partial_utf8_len = 0;
                c.len_utf8() - old_bytes
            },
            Err(err) => {
                let valid_bytes = err.valid_up_to();
                // If we have any valid bytes, that means we partially copied
                // another utf8 character into `partial_utf8`. Since we only
                // care about the first character, we just ignore the rest.
                if valid_bytes > 0 {
                    // SAFETY: `from_utf8` validated the first `valid_bytes`
                    // bytes, and there is at least one of them.
                    let c = unsafe {
                        let parsed = str::from_utf8_unchecked(&self.partial_utf8[..valid_bytes]);
                        parsed.chars().next().unwrap_unchecked()
                    };

                    Self::dispatch_char(performer, c);

                    self.partial_utf8_len = 0;
                    // Only that character is consumed; what follows it in
                    // the buffer is still in `bytes` and is parsed again.
                    return c.len_utf8() - old_bytes;
                }

                match err.error_len() {
                    // If the partial character was also invalid, emit the
                    // replacement character.
                    Some(invalid_len) => {
                        performer.print('�');

                        self.partial_utf8_len = 0;
                        invalid_len - old_bytes
                    },
                    // If the character still isn't complete, wait for more
                    // data.
                    None => to_copy,
                }
            },
        }
    }

    /// Handle ground dispatch of print/execute for all characters in a string.
    ///
    /// Runs of printable ASCII go to [`Perform::print_ascii`] in one call, and
    /// runs of other printable characters to [`Perform::print_text`].
    #[inline]
    fn ground_dispatch<P: Perform>(performer: &mut P, mut text: &str) {
        while !text.is_empty() {
            let run = printable_ascii_run(text.as_bytes());
            if run > 0 {
                // An ASCII byte always ends on a char boundary.
                let (ascii, rest) = text.split_at(run);
                performer.print_ascii(ascii);
                text = rest;
                continue;
            }

            let run = non_ascii_text_run(text.as_bytes());
            if run > 0 {
                // The run ends before an ASCII byte or the lead byte of a C1
                // control, so on a char boundary.
                let (run, rest) = text.split_at(run);
                performer.print_text(run);
                text = rest;
                continue;
            }

            // A C0 or C1 control, or DEL.
            let mut chars = text.chars();
            if let Some(c) = chars.next() {
                Self::dispatch_char(performer, c);
            }
            text = chars.as_str();
        }
    }

    /// Dispatch one character from ground: C0 and C1 controls are executed,
    /// everything else is printed.
    #[inline(always)]
    fn dispatch_char<P: Perform>(performer: &mut P, c: char) {
        match c {
            '\x00'..='\x1f' | '\u{80}'..='\u{9f}' => performer.execute(c as u8),
            _ => performer.print(c),
        }
    }
}

/// Whether `byte` is printable ASCII, from space through `~`.
#[inline(always)]
fn is_printable_ascii(byte: u8) -> bool {
    matches!(byte, 0x20..=0x7E)
}

/// Length of the leading run of printable ASCII in `bytes`.
#[inline]
fn printable_ascii_run(bytes: &[u8]) -> usize {
    leading_run(bytes, is_printable_ascii)
}

/// Length of the leading run of non-ASCII characters in `bytes` that are not C1
/// controls.
#[inline]
fn non_ascii_text_run(bytes: &[u8]) -> usize {
    let run = leading_run(bytes, |byte| byte >= 0x80);
    // C1 controls, U+0080 through U+009F, are encoded as C2 80 through C2 9F.
    memchr::memchr_iter(0xC2, &bytes[..run])
        .find(|&i| matches!(bytes.get(i + 1), Some(0x80..=0x9F)))
        .unwrap_or(run)
}

/// Length of the leading run of bytes in `bytes` that `pred` accepts.
#[inline(always)]
// `as_chunks::<16>()` parses non-ASCII text about 10% slower here.
#[allow(clippy::chunks_exact_to_as_chunks)]
fn leading_run(bytes: &[u8], pred: impl Fn(u8) -> bool) -> usize {
    // Whole blocks are checked without an early exit so the loop vectorizes;
    // the tail and the block that ended the run are scanned byte by byte.
    let mut len = 0;
    for block in bytes.chunks_exact(16) {
        if !block.iter().all(|&b| pred(b)) {
            break;
        }
        len += block.len();
    }
    let tail = &bytes[len..];
    len + tail.iter().position(|&b| !pred(b)).unwrap_or(tail.len())
}

#[derive(PartialEq, Eq, Debug, Default, Copy, Clone)]
enum State {
    CsiEntry,
    CsiIgnore,
    CsiIntermediate,
    CsiParam,
    DcsEntry,
    DcsIgnore,
    DcsIntermediate,
    DcsParam,
    DcsPassthrough,
    Escape,
    EscapeIntermediate,
    OscString,
    SosPmApcString,
    #[default]
    Ground,
}

/// Performs actions requested by the Parser
///
/// Actions in this case mean, for example, handling a CSI escape sequence
/// describing cursor movement, or simply printing characters to the screen.
///
/// The methods on this type correspond to actions described in
/// <http://vt100.net/emu/dec_ansi_parser>. I've done my best to describe them in
/// a useful way in my own words for completeness, but the site should be
/// referenced if something isn't clear. If the site disappears at some point in
/// the future, consider checking archive.org.
pub trait Perform {
    /// Draw a character to the screen and update states.
    fn print(&mut self, _c: char) {}

    /// Draw a run of printable ASCII (space through `~`) to the screen.
    ///
    /// This is equivalent to calling [`Perform::print`] for every character
    /// in `text`, which is what the default implementation does. Overriding
    /// it lets a performer write a whole run at once.
    ///
    /// One run of text may arrive over several calls, for example when it is
    /// split across calls to [`Parser::advance`].
    #[inline]
    fn print_ascii(&mut self, text: &str) {
        for c in text.chars() {
            self.print(c);
        }
    }

    /// Draw a run of characters outside ASCII, none of them a C1 control, to
    /// the screen.
    ///
    /// This is equivalent to calling [`Perform::print`] for every character
    /// in `text`, which is what the default implementation does. Overriding
    /// it lets a performer write a whole run at once.
    ///
    /// One run of text may arrive over several calls, for example when it is
    /// split across calls to [`Parser::advance`], and characters completed
    /// across calls still go to [`Perform::print`].
    #[inline]
    fn print_text(&mut self, text: &str) {
        for c in text.chars() {
            self.print(c);
        }
    }

    /// Execute a C0 or C1 control function.
    fn execute(&mut self, _byte: u8) {}

    /// Invoked when a final character arrives in first part of device control
    /// string.
    ///
    /// The control function should be determined from the private marker, final
    /// character, and execute with a parameter list. A handler should be
    /// selected for remaining characters in the string; the handler
    /// function should subsequently be called by `put` for every character in
    /// the control string.
    ///
    /// The `ignore` flag indicates that more than two intermediates arrived and
    /// subsequent characters were ignored.
    fn hook(&mut self, _params: &Params, _intermediates: &[u8], _ignore: bool, _action: char) {}

    /// Pass bytes as part of a device control string to the handle chosen in
    /// `hook`. C0 controls will also be passed to the handler.
    ///
    /// Only called through the default [`Perform::put_slice`].
    fn put(&mut self, _byte: u8) {}

    /// Pass a run of bytes of a device control string to the handler chosen
    /// in `hook`.
    ///
    /// This is equivalent to calling [`Perform::put`] for every byte, which
    /// is what the default implementation does. Overriding it lets a handler
    /// take a whole run at once.
    ///
    /// One run of data may arrive over several calls, for example when it is
    /// split across calls to [`Parser::advance`].
    #[inline]
    fn put_slice(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.put(byte);
        }
    }

    /// Called when a device control string is terminated.
    ///
    /// The previously selected handler should be notified that the DCS has
    /// terminated.
    fn unhook(&mut self) {}

    /// Dispatch an operating system command.
    fn osc_dispatch(&mut self, _params: &[&[u8]], _bell_terminated: bool) {}

    /// A final character has arrived for a CSI sequence
    ///
    /// The `ignore` flag indicates that either more than two intermediates
    /// arrived or the number of parameters exceeded the maximum supported
    /// length, and subsequent characters were ignored.
    fn csi_dispatch(
        &mut self,
        _params: &Params,
        _intermediates: &[u8],
        _ignore: bool,
        _action: char,
    ) {
    }

    /// The final character of an escape sequence has arrived.
    ///
    /// The `ignore` flag indicates that more than two intermediates arrived and
    /// subsequent characters were ignored.
    fn esc_dispatch(&mut self, _intermediates: &[u8], _ignore: bool, _byte: u8) {}
}

#[cfg(all(test, not(feature = "std")))]
#[macro_use]
extern crate std;

#[cfg(test)]
mod tests {
    use std::string::String;
    use std::vec::Vec;

    use super::*;

    const OSC_BYTES: &[u8] = &[
        0x1B, 0x5D, // Begin OSC
        b'2', b';', b'j', b'w', b'i', b'l', b'm', b'@', b'j', b'w', b'i', b'l', b'm', b'-', b'd',
        b'e', b's', b'k', b':', b' ', b'~', b'/', b'c', b'o', b'd', b'e', b'/', b'a', b'l', b'a',
        b'c', b'r', b'i', b't', b't', b'y', 0x07, // End OSC
    ];

    #[derive(Default)]
    struct Dispatcher {
        dispatched: Vec<Sequence>,
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Sequence {
        Osc(Vec<Vec<u8>>, bool),
        Csi(Vec<Vec<u16>>, Vec<u8>, bool, char),
        Esc(Vec<u8>, bool, u8),
        DcsHook(Vec<Vec<u16>>, Vec<u8>, bool, char),
        DcsPut(u8),
        Print(char),
        Execute(u8),
        DcsUnhook,
    }

    impl Perform for Dispatcher {
        fn osc_dispatch(&mut self, params: &[&[u8]], bell_terminated: bool) {
            let params = params.iter().map(|p| p.to_vec()).collect();
            self.dispatched.push(Sequence::Osc(params, bell_terminated));
        }

        fn csi_dispatch(&mut self, params: &Params, intermediates: &[u8], ignore: bool, c: char) {
            let params = params.iter().map(|subparam| subparam.to_vec()).collect();
            let intermediates = intermediates.to_vec();
            self.dispatched.push(Sequence::Csi(params, intermediates, ignore, c));
        }

        fn esc_dispatch(&mut self, intermediates: &[u8], ignore: bool, byte: u8) {
            let intermediates = intermediates.to_vec();
            self.dispatched.push(Sequence::Esc(intermediates, ignore, byte));
        }

        fn hook(&mut self, params: &Params, intermediates: &[u8], ignore: bool, c: char) {
            let params = params.iter().map(|subparam| subparam.to_vec()).collect();
            let intermediates = intermediates.to_vec();
            self.dispatched.push(Sequence::DcsHook(params, intermediates, ignore, c));
        }

        fn put(&mut self, byte: u8) {
            self.dispatched.push(Sequence::DcsPut(byte));
        }

        fn unhook(&mut self) {
            self.dispatched.push(Sequence::DcsUnhook);
        }

        fn print(&mut self, c: char) {
            self.dispatched.push(Sequence::Print(c));
        }

        fn execute(&mut self, byte: u8) {
            self.dispatched.push(Sequence::Execute(byte));
        }
    }

    #[test]
    fn parse_osc() {
        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, OSC_BYTES);

        assert_eq!(dispatcher.dispatched.len(), 1);
        match &dispatcher.dispatched[0] {
            Sequence::Osc(params, _) => {
                assert_eq!(params.len(), 2);
                assert_eq!(params[0], &OSC_BYTES[2..3]);
                assert_eq!(params[1], &OSC_BYTES[4..(OSC_BYTES.len() - 1)]);
            },
            _ => panic!("expected osc sequence"),
        }
    }

    #[test]
    fn parse_empty_osc() {
        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, &[0x1B, 0x5D, 0x07]);

        assert_eq!(dispatcher.dispatched.len(), 1);
        match &dispatcher.dispatched[0] {
            Sequence::Osc(..) => (),
            _ => panic!("expected osc sequence"),
        }
    }

    #[test]
    fn parse_osc_max_params() {
        let params = ";".repeat(params::MAX_PARAMS + 1);
        let input = format!("\x1b]{}\x1b", &params[..]).into_bytes();
        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, &input);

        assert_eq!(dispatcher.dispatched.len(), 1);
        match &dispatcher.dispatched[0] {
            Sequence::Osc(params, _) => {
                assert_eq!(params.len(), MAX_OSC_PARAMS);
                assert!(params[..MAX_OSC_PARAMS - 1].iter().all(Vec::is_empty));
                let rest = params::MAX_PARAMS + 1 - (MAX_OSC_PARAMS - 1);
                assert_eq!(params[MAX_OSC_PARAMS - 1], ";".repeat(rest).into_bytes());
            },
            _ => panic!("expected osc sequence"),
        }
    }

    #[test]
    fn osc_last_param_keeps_the_rest() {
        let fields: Vec<String> = (0..20).map(|i| i.to_string()).collect();
        let input = format!("\x1b]{}\x07", fields.join(";")).into_bytes();
        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, &input);

        assert_eq!(dispatcher.dispatched.len(), 1);
        match &dispatcher.dispatched[0] {
            Sequence::Osc(params, _) => {
                assert_eq!(params.len(), MAX_OSC_PARAMS);
                for (param, field) in params.iter().zip(&fields[..MAX_OSC_PARAMS - 1]) {
                    assert_eq!(param, field.as_bytes());
                }
                let rest = fields[MAX_OSC_PARAMS - 1..].join(";");
                assert_eq!(params[MAX_OSC_PARAMS - 1], rest.into_bytes());
            },
            _ => panic!("expected osc sequence"),
        }
    }

    #[test]
    fn osc_bell_terminated() {
        const INPUT: &[u8] = b"\x1b]11;ff/00/ff\x07";
        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);

        assert_eq!(dispatcher.dispatched.len(), 1);
        match &dispatcher.dispatched[0] {
            Sequence::Osc(_, true) => (),
            _ => panic!("expected osc with bell terminator"),
        }
    }

    #[test]
    fn osc_c0_st_terminated() {
        const INPUT: &[u8] = b"\x1b]11;ff/00/ff\x1b\\";
        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);

        assert_eq!(dispatcher.dispatched.len(), 2);
        match &dispatcher.dispatched[0] {
            Sequence::Osc(_, false) => (),
            _ => panic!("expected osc with ST terminator"),
        }
    }

    #[test]
    fn parse_osc_with_utf8_arguments() {
        const INPUT: &[u8] = &[
            0x0D, 0x1B, 0x5D, 0x32, 0x3B, 0x65, 0x63, 0x68, 0x6F, 0x20, 0x27, 0xC2, 0xAF, 0x5C,
            0x5F, 0x28, 0xE3, 0x83, 0x84, 0x29, 0x5F, 0x2F, 0xC2, 0xAF, 0x27, 0x20, 0x26, 0x26,
            0x20, 0x73, 0x6C, 0x65, 0x65, 0x70, 0x20, 0x31, 0x07,
        ];
        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);

        assert_eq!(dispatcher.dispatched[0], Sequence::Execute(b'\r'));
        let osc_data = INPUT[5..(INPUT.len() - 1)].into();
        assert_eq!(dispatcher.dispatched[1], Sequence::Osc(vec![vec![b'2'], osc_data], true));
        assert_eq!(dispatcher.dispatched.len(), 2);
    }

    #[test]
    fn osc_containing_string_terminator() {
        const INPUT: &[u8] = b"\x1b]2;\xe6\x9c\xab\x1b\\";
        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);

        assert_eq!(dispatcher.dispatched.len(), 2);
        match &dispatcher.dispatched[0] {
            Sequence::Osc(params, _) => {
                assert_eq!(params[1], &INPUT[4..(INPUT.len() - 2)]);
            },
            _ => panic!("expected osc sequence"),
        }
    }

    #[test]
    fn exceed_max_buffer_size() {
        const NUM_BYTES: usize = MAX_OSC_RAW + 100;
        const INPUT_START: &[u8] = b"\x1b]52;s";
        const INPUT_END: &[u8] = b"\x07";

        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        // Create valid OSC escape
        parser.advance(&mut dispatcher, INPUT_START);

        // Exceed max buffer size
        parser.advance(&mut dispatcher, &[b'a'; NUM_BYTES]);

        // Terminate escape for dispatch
        parser.advance(&mut dispatcher, INPUT_END);

        assert_eq!(dispatcher.dispatched.len(), 1);
        match &dispatcher.dispatched[0] {
            Sequence::Osc(params, _) => {
                assert_eq!(params.len(), 2);
                assert_eq!(params[0], b"52");

                #[cfg(feature = "std")]
                assert_eq!(params[1].len(), NUM_BYTES + INPUT_END.len());

                #[cfg(not(feature = "std"))]
                assert_eq!(params[1].len(), MAX_OSC_RAW - params[0].len());
            },
            _ => panic!("expected osc sequence"),
        }
    }

    #[test]
    fn parse_csi_max_params() {
        // This will build a list of repeating '1;'s
        // The length is MAX_PARAMS - 1 because the last semicolon is
        // interpreted as an implicit zero, making the total number of
        // parameters MAX_PARAMS
        let params = "1;".repeat(params::MAX_PARAMS - 1);
        let input = format!("\x1b[{}p", &params[..]).into_bytes();

        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, &input);

        assert_eq!(dispatcher.dispatched.len(), 1);
        match &dispatcher.dispatched[0] {
            Sequence::Csi(params, _, ignore, _) => {
                assert_eq!(params.len(), params::MAX_PARAMS);
                assert!(!ignore);
            },
            _ => panic!("expected csi sequence"),
        }
    }

    #[test]
    fn parse_csi_params_ignore_long_params() {
        // This will build a list of repeating '1;'s
        // The length is MAX_PARAMS because the last semicolon is interpreted
        // as an implicit zero, making the total number of parameters
        // MAX_PARAMS + 1
        let params = "1;".repeat(params::MAX_PARAMS);
        let input = format!("\x1b[{}p", &params[..]).into_bytes();

        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, &input);

        assert_eq!(dispatcher.dispatched.len(), 1);
        match &dispatcher.dispatched[0] {
            Sequence::Csi(params, _, ignore, _) => {
                assert_eq!(params.len(), params::MAX_PARAMS);
                assert!(ignore);
            },
            _ => panic!("expected csi sequence"),
        }
    }

    #[test]
    fn parse_csi_params_trailing_semicolon() {
        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, b"\x1b[4;m");

        assert_eq!(dispatcher.dispatched.len(), 1);
        match &dispatcher.dispatched[0] {
            Sequence::Csi(params, ..) => assert_eq!(params, &[[4], [0]]),
            _ => panic!("expected csi sequence"),
        }
    }

    #[test]
    fn parse_csi_params_leading_semicolon() {
        // Create dispatcher and check state
        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, b"\x1b[;4m");

        assert_eq!(dispatcher.dispatched.len(), 1);
        match &dispatcher.dispatched[0] {
            Sequence::Csi(params, ..) => assert_eq!(params, &[[0], [4]]),
            _ => panic!("expected csi sequence"),
        }
    }

    #[test]
    fn parse_long_csi_param() {
        // The important part is the parameter, which is (i64::MAX + 1)
        const INPUT: &[u8] = b"\x1b[9223372036854775808m";
        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);

        assert_eq!(dispatcher.dispatched.len(), 1);
        match &dispatcher.dispatched[0] {
            Sequence::Csi(params, ..) => assert_eq!(params, &[[u16::MAX]]),
            _ => panic!("expected csi sequence"),
        }
    }

    #[test]
    fn csi_reset() {
        const INPUT: &[u8] = b"\x1b[3;1\x1b[?1049h";
        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);

        assert_eq!(dispatcher.dispatched.len(), 1);
        match &dispatcher.dispatched[0] {
            Sequence::Csi(params, intermediates, ignore, _) => {
                assert_eq!(intermediates, b"?");
                assert_eq!(params, &[[1049]]);
                assert!(!ignore);
            },
            _ => panic!("expected csi sequence"),
        }
    }

    #[test]
    fn csi_subparameters() {
        const INPUT: &[u8] = b"\x1b[38:2:255:0:255;1m";
        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);

        assert_eq!(dispatcher.dispatched.len(), 1);
        match &dispatcher.dispatched[0] {
            Sequence::Csi(params, intermediates, ignore, _) => {
                assert_eq!(params, &[vec![38, 2, 255, 0, 255], vec![1]]);
                assert_eq!(intermediates, &[]);
                assert!(!ignore);
            },
            _ => panic!("expected csi sequence"),
        }
    }

    #[test]
    fn parse_dcs_max_params() {
        let params = "1;".repeat(params::MAX_PARAMS + 1);
        let input = format!("\x1bP{}p", &params[..]).into_bytes();
        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, &input);

        assert_eq!(dispatcher.dispatched.len(), 1);
        match &dispatcher.dispatched[0] {
            Sequence::DcsHook(params, _, ignore, _) => {
                assert_eq!(params.len(), params::MAX_PARAMS);
                assert!(params.iter().all(|param| param == &[1]));
                assert!(ignore);
            },
            _ => panic!("expected dcs sequence"),
        }
    }

    #[test]
    fn dcs_reset() {
        const INPUT: &[u8] = b"\x1b[3;1\x1bP1$tx\x9c";
        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);

        assert_eq!(dispatcher.dispatched.len(), 3);
        match &dispatcher.dispatched[0] {
            Sequence::DcsHook(params, intermediates, ignore, _) => {
                assert_eq!(intermediates, b"$");
                assert_eq!(params, &[[1]]);
                assert!(!ignore);
            },
            _ => panic!("expected dcs sequence"),
        }
        assert_eq!(dispatcher.dispatched[1], Sequence::DcsPut(b'x'));
        assert_eq!(dispatcher.dispatched[2], Sequence::DcsUnhook);
    }

    #[test]
    fn parse_dcs() {
        const INPUT: &[u8] = b"\x1bP0;1|17/ab\x9c";
        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);

        assert_eq!(dispatcher.dispatched.len(), 7);
        match &dispatcher.dispatched[0] {
            Sequence::DcsHook(params, _, _, c) => {
                assert_eq!(params, &[[0], [1]]);
                assert_eq!(c, &'|');
            },
            _ => panic!("expected dcs sequence"),
        }
        for (i, byte) in b"17/ab".iter().enumerate() {
            assert_eq!(dispatcher.dispatched[1 + i], Sequence::DcsPut(*byte));
        }
        assert_eq!(dispatcher.dispatched[6], Sequence::DcsUnhook);
    }

    #[test]
    fn intermediate_reset_on_dcs_exit() {
        const INPUT: &[u8] = b"\x1bP=1sZZZ\x1b+\x5c";
        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);

        assert_eq!(dispatcher.dispatched.len(), 6);
        match &dispatcher.dispatched[5] {
            Sequence::Esc(intermediates, ..) => assert_eq!(intermediates, b"+"),
            _ => panic!("expected esc sequence"),
        }
    }

    #[test]
    fn esc_reset() {
        const INPUT: &[u8] = b"\x1b[3;1\x1b(A";
        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);

        assert_eq!(dispatcher.dispatched.len(), 1);
        match &dispatcher.dispatched[0] {
            Sequence::Esc(intermediates, ignore, byte) => {
                assert_eq!(intermediates, b"(");
                assert_eq!(*byte, b'A');
                assert!(!ignore);
            },
            _ => panic!("expected esc sequence"),
        }
    }

    #[test]
    fn esc_reset_intermediates() {
        const INPUT: &[u8] = b"\x1b[?2004l\x1b#8";
        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);

        assert_eq!(dispatcher.dispatched.len(), 2);
        assert_eq!(dispatcher.dispatched[0], Sequence::Csi(vec![vec![2004]], vec![63], false, 'l'));
        assert_eq!(dispatcher.dispatched[1], Sequence::Esc(vec![35], false, 56));
    }

    #[test]
    fn params_buffer_filled_with_subparam() {
        const INPUT: &[u8] = b"\x1b[::::::::::::::::::::::::::::::::x\x1b";
        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);

        assert_eq!(dispatcher.dispatched.len(), 1);
        match &dispatcher.dispatched[0] {
            Sequence::Csi(params, intermediates, ignore, c) => {
                assert_eq!(intermediates, &[]);
                assert_eq!(params, &[[0; 32]]);
                assert_eq!(c, &'x');
                assert!(ignore);
            },
            _ => panic!("expected csi sequence"),
        }
    }

    #[cfg(not(feature = "std"))]
    #[test]
    fn build_with_fixed_size() {
        const INPUT: &[u8] = b"\x1b[3;1\x1b[?1049h";
        let mut dispatcher = Dispatcher::default();
        let mut parser: Parser<30> = Parser::new_with_size();

        parser.advance(&mut dispatcher, INPUT);

        assert_eq!(dispatcher.dispatched.len(), 1);
        match &dispatcher.dispatched[0] {
            Sequence::Csi(params, intermediates, ignore, _) => {
                assert_eq!(intermediates, b"?");
                assert_eq!(params, &[[1049]]);
                assert!(!ignore);
            },
            _ => panic!("expected csi sequence"),
        }
    }

    #[cfg(not(feature = "std"))]
    #[test]
    fn exceed_fixed_osc_buffer_size() {
        const OSC_BUFFER_SIZE: usize = 32;
        const NUM_BYTES: usize = OSC_BUFFER_SIZE + 100;
        const INPUT_START: &[u8] = b"\x1b]52;";
        const INPUT_END: &[u8] = b"\x07";

        let mut dispatcher = Dispatcher::default();
        let mut parser: Parser<OSC_BUFFER_SIZE> = Parser::new_with_size();

        // Create valid OSC escape
        parser.advance(&mut dispatcher, INPUT_START);

        // Exceed max buffer size
        parser.advance(&mut dispatcher, &[b'a'; NUM_BYTES]);

        // Terminate escape for dispatch
        parser.advance(&mut dispatcher, INPUT_END);

        assert_eq!(dispatcher.dispatched.len(), 1);
        match &dispatcher.dispatched[0] {
            Sequence::Osc(params, _) => {
                assert_eq!(params.len(), 2);
                assert_eq!(params[0], b"52");
                assert_eq!(params[1].len(), OSC_BUFFER_SIZE - params[0].len());
                for item in params[1].iter() {
                    assert_eq!(*item, b'a');
                }
            },
            _ => panic!("expected osc sequence"),
        }
    }

    #[cfg(not(feature = "std"))]
    #[test]
    fn fixed_size_osc_containing_string_terminator() {
        const INPUT_START: &[u8] = b"\x1b]2;";
        const INPUT_MIDDLE: &[u8] = b"s\xe6\x9c\xab";
        const INPUT_END: &[u8] = b"\x1b\\";

        let mut dispatcher = Dispatcher::default();
        let mut parser: Parser<5> = Parser::new_with_size();

        parser.advance(&mut dispatcher, INPUT_START);
        parser.advance(&mut dispatcher, INPUT_MIDDLE);
        parser.advance(&mut dispatcher, INPUT_END);

        assert_eq!(dispatcher.dispatched.len(), 2);
        match &dispatcher.dispatched[0] {
            Sequence::Osc(params, false) => {
                assert_eq!(params[0], b"2");
                assert_eq!(params[1], INPUT_MIDDLE);
            },
            _ => panic!("expected osc sequence"),
        }
    }

    #[test]
    fn unicode() {
        const INPUT: &[u8] = b"\xF0\x9F\x8E\x89_\xF0\x9F\xA6\x80\xF0\x9F\xA6\x80_\xF0\x9F\x8E\x89";

        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);

        assert_eq!(dispatcher.dispatched.len(), 6);
        assert_eq!(dispatcher.dispatched[0], Sequence::Print('🎉'));
        assert_eq!(dispatcher.dispatched[1], Sequence::Print('_'));
        assert_eq!(dispatcher.dispatched[2], Sequence::Print('🦀'));
        assert_eq!(dispatcher.dispatched[3], Sequence::Print('🦀'));
        assert_eq!(dispatcher.dispatched[4], Sequence::Print('_'));
        assert_eq!(dispatcher.dispatched[5], Sequence::Print('🎉'));
    }

    #[test]
    fn invalid_utf8() {
        const INPUT: &[u8] = b"a\xEF\xBCb";

        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);

        assert_eq!(dispatcher.dispatched.len(), 3);
        assert_eq!(dispatcher.dispatched[0], Sequence::Print('a'));
        assert_eq!(dispatcher.dispatched[1], Sequence::Print('�'));
        assert_eq!(dispatcher.dispatched[2], Sequence::Print('b'));
    }

    #[test]
    fn partial_utf8() {
        const INPUT: &[u8] = b"\xF0\x9F\x9A\x80";

        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, &INPUT[..1]);
        parser.advance(&mut dispatcher, &INPUT[1..2]);
        parser.advance(&mut dispatcher, &INPUT[2..3]);
        parser.advance(&mut dispatcher, &INPUT[3..]);

        assert_eq!(dispatcher.dispatched.len(), 1);
        assert_eq!(dispatcher.dispatched[0], Sequence::Print('🚀'));
    }

    #[test]
    fn partial_utf8_separating_utf8() {
        // This is different from the `partial_utf8` test since it has a
        // multi-byte UTF8 character after the partial UTF8 state, causing a
        // partial byte to be present in the `partial_utf8` buffer after the
        // 2-byte codepoint.

        // "ĸ🎉"
        const INPUT: &[u8] = b"\xC4\xB8\xF0\x9F\x8E\x89";

        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, &INPUT[..1]);
        parser.advance(&mut dispatcher, &INPUT[1..]);

        assert_eq!(dispatcher.dispatched.len(), 2);
        assert_eq!(dispatcher.dispatched[0], Sequence::Print('ĸ'));
        assert_eq!(dispatcher.dispatched[1], Sequence::Print('🎉'));
    }

    #[test]
    fn partial_invalid_utf8() {
        const INPUT: &[u8] = b"a\xEF\xBCb";

        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, &INPUT[..1]);
        parser.advance(&mut dispatcher, &INPUT[1..2]);
        parser.advance(&mut dispatcher, &INPUT[2..3]);
        parser.advance(&mut dispatcher, &INPUT[3..]);

        assert_eq!(dispatcher.dispatched.len(), 3);
        assert_eq!(dispatcher.dispatched[0], Sequence::Print('a'));
        assert_eq!(dispatcher.dispatched[1], Sequence::Print('�'));
        assert_eq!(dispatcher.dispatched[2], Sequence::Print('b'));
    }

    #[test]
    fn partial_invalid_utf8_split() {
        const INPUT: &[u8] = b"\xE4\xBF\x99\xB5";

        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, &INPUT[..2]);
        parser.advance(&mut dispatcher, &INPUT[2..]);

        assert_eq!(dispatcher.dispatched[0], Sequence::Print('俙'));
        assert_eq!(dispatcher.dispatched[1], Sequence::Print('�'));
    }

    #[test]
    fn partial_utf8_into_esc() {
        const INPUT: &[u8] = b"\xD8\x1b012";

        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);

        assert_eq!(dispatcher.dispatched.len(), 4);
        assert_eq!(dispatcher.dispatched[0], Sequence::Print('�'));
        assert_eq!(dispatcher.dispatched[1], Sequence::Esc(Vec::new(), false, b'0'));
        assert_eq!(dispatcher.dispatched[2], Sequence::Print('1'));
        assert_eq!(dispatcher.dispatched[3], Sequence::Print('2'));
    }

    #[test]
    fn invalid_utf8_runs() {
        // Several invalid sequences before an escape, so skipping one must
        // continue with the next instead of rescanning for the escape.
        const INPUT: &[u8] = b"a\xFF\xFEb\xE2\x82c\x1b[m";

        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);

        assert_eq!(
            dispatcher.dispatched,
            [
                Sequence::Print('a'),
                Sequence::Print('�'),
                Sequence::Print('�'),
                Sequence::Print('b'),
                Sequence::Print('�'),
                Sequence::Print('c'),
                Sequence::Csi(vec![vec![0]], vec![], false, 'm'),
            ]
        );
    }

    #[test]
    fn bytes_after_a_completed_partial_character_are_kept() {
        // "é", then "a" and an invalid byte within the 4-byte partial
        // buffer: only the "é" is taken from it.
        const INPUT: &[u8] = b"\xC3\xA9a\xFFbc";

        for split in 0..=INPUT.len() {
            let mut dispatcher = Dispatcher::default();
            let mut parser = Parser::new();

            parser.advance(&mut dispatcher, &INPUT[..split]);
            parser.advance(&mut dispatcher, &INPUT[split..]);

            assert_eq!(
                dispatcher.dispatched,
                [
                    Sequence::Print('é'),
                    Sequence::Print('a'),
                    Sequence::Print('�'),
                    Sequence::Print('b'),
                    Sequence::Print('c'),
                ],
                "split at {split}"
            );
        }
    }

    #[test]
    fn c1_split_across_advances() {
        // U+0085 (NEL) encoded as UTF-8 is executed, however it arrives.
        const INPUT: &[u8] = b"\xC2\x85a";

        for split in 0..=INPUT.len() {
            let mut dispatcher = Dispatcher::default();
            let mut parser = Parser::new();

            parser.advance(&mut dispatcher, &INPUT[..split]);
            parser.advance(&mut dispatcher, &INPUT[split..]);

            assert_eq!(
                dispatcher.dispatched,
                [Sequence::Execute(0x85), Sequence::Print('a')],
                "split at {split}"
            );
        }
    }

    #[test]
    fn osc_cancelled_by_can() {
        const INPUT: &[u8] = b"\x1b]2;abc\x18\x1b]0;x\x07";

        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);

        assert_eq!(
            dispatcher.dispatched,
            [Sequence::Execute(0x18), Sequence::Osc(vec![b"0".to_vec(), b"x".to_vec()], true),]
        );
    }

    #[test]
    fn params_size_hint_counts_parameters() {
        struct Hint(Option<(usize, Option<usize>)>);

        impl Perform for Hint {
            fn csi_dispatch(&mut self, params: &Params, _: &[u8], _: bool, _: char) {
                self.0 = Some(params.iter().size_hint());
            }
        }

        let mut hint = Hint(None);
        let mut parser = Parser::new();

        parser.advance(&mut hint, b"\x1b[38:2:1:2:3m");

        assert_eq!(hint.0, Some((1, Some(5))));
    }

    #[test]
    fn non_ascii_text_run_lengths() {
        assert_eq!(non_ascii_text_run(b""), 0);
        assert_eq!(non_ascii_text_run(b"a\xC3\xA9"), 0);
        assert_eq!(non_ascii_text_run("éü€😀".as_bytes()), 11);
        assert_eq!(non_ascii_text_run("é€a".as_bytes()), 5);
        // A C1 control ends it, other characters encoded with C2 don't.
        assert_eq!(non_ascii_text_run("é¡\u{85}ü".as_bytes()), 4);
        assert_eq!(non_ascii_text_run("\u{9F}é".as_bytes()), 0);
        let long = "日本語".repeat(10);
        assert_eq!(non_ascii_text_run(long.as_bytes()), long.len());
    }

    #[test]
    fn printable_ascii_run_lengths() {
        let long = [b'a'; 40];
        assert_eq!(printable_ascii_run(&long), 40);
        assert_eq!(printable_ascii_run(b""), 0);
        assert_eq!(printable_ascii_run(b"\n"), 0);
        for stop in 0..40 {
            let mut bytes = long;
            bytes[stop] = b'\n';
            assert_eq!(printable_ascii_run(&bytes), stop, "stop at {stop}");
        }
    }

    #[test]
    fn c1s() {
        const INPUT: &[u8] = b"\x00\x1f\x80\x90\x98\x9b\x9c\x9d\x9e\x9fa";

        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);

        assert_eq!(dispatcher.dispatched.len(), 11);
        assert_eq!(dispatcher.dispatched[0], Sequence::Execute(0));
        assert_eq!(dispatcher.dispatched[1], Sequence::Execute(31));
        assert_eq!(dispatcher.dispatched[2], Sequence::Execute(128));
        assert_eq!(dispatcher.dispatched[3], Sequence::Execute(144));
        assert_eq!(dispatcher.dispatched[4], Sequence::Execute(152));
        assert_eq!(dispatcher.dispatched[5], Sequence::Execute(155));
        assert_eq!(dispatcher.dispatched[6], Sequence::Execute(156));
        assert_eq!(dispatcher.dispatched[7], Sequence::Execute(157));
        assert_eq!(dispatcher.dispatched[8], Sequence::Execute(158));
        assert_eq!(dispatcher.dispatched[9], Sequence::Execute(159));
        assert_eq!(dispatcher.dispatched[10], Sequence::Print('a'));
    }

    #[test]
    fn execute_anywhere() {
        const INPUT: &[u8] = b"\x18\x1a";

        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);

        assert_eq!(dispatcher.dispatched.len(), 2);
        assert_eq!(dispatcher.dispatched[0], Sequence::Execute(0x18));
        assert_eq!(dispatcher.dispatched[1], Sequence::Execute(0x1A));
    }

    /// Records ASCII and other text runs as they arrive, and everything else
    /// like `Dispatcher`.
    #[derive(Default)]
    struct RunDispatcher {
        runs: Vec<String>,
        texts: Vec<String>,
        puts: Vec<Vec<u8>>,
        inner: Dispatcher,
    }

    impl Perform for RunDispatcher {
        fn print_ascii(&mut self, text: &str) {
            assert!(text.bytes().all(is_printable_ascii), "{text:?}");
            self.runs.push(text.into());
            self.inner.print_ascii(text);
        }

        fn print_text(&mut self, text: &str) {
            assert!(
                text.chars().all(|c| !c.is_ascii() && !('\u{80}'..='\u{9F}').contains(&c)),
                "{text:?}"
            );
            self.texts.push(text.into());
            self.inner.print_text(text);
        }

        fn print(&mut self, c: char) {
            self.inner.print(c);
        }

        fn execute(&mut self, byte: u8) {
            self.inner.execute(byte);
        }

        fn csi_dispatch(&mut self, params: &Params, intermediates: &[u8], ignore: bool, c: char) {
            self.inner.csi_dispatch(params, intermediates, ignore, c);
        }

        fn hook(&mut self, params: &Params, intermediates: &[u8], ignore: bool, c: char) {
            self.inner.hook(params, intermediates, ignore, c);
        }

        fn put_slice(&mut self, bytes: &[u8]) {
            self.puts.push(bytes.to_vec());
            self.inner.put_slice(bytes);
        }

        fn unhook(&mut self) {
            self.inner.unhook();
        }
    }

    #[test]
    fn put_slice_receives_whole_runs() {
        let mut dispatcher = RunDispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, b"\x1bPq#0;2\x7f!3~\n-\xff$\x1b\\");

        assert_eq!(dispatcher.puts, [&b"#0;2"[..], b"!3~\n-", b"$"]);
    }

    #[test]
    fn ground_matches_feeding_one_byte_at_a_time() {
        let input: &[u8] = b"plain\x1b[1mab\xc3\xa9cd\x1b[mx\xff\xfey\r\n\xc2\x85z\x1b[m\
            \xe6\xbc\xa2\x1b[m~ \x7f!\xf0\x9f\x91\x8d\xe2\x82\x1b[mend\xc3";

        let mut expected = Dispatcher::default();
        let mut parser = Parser::new();
        for byte in input.chunks(1) {
            parser.advance(&mut expected, byte);
        }

        let mut dispatcher = Dispatcher::default();
        Parser::new().advance(&mut dispatcher, input);

        assert_eq!(dispatcher.dispatched, expected.dispatched);
    }

    #[test]
    fn all_ascii_ground_segments() {
        let mut dispatcher = RunDispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, b"abc\x1b[1m");
        parser.advance(&mut dispatcher, b"xyz");
        assert_eq!(parser.state, State::Ground);
        parser.advance(&mut dispatcher, b"\xc3\xa9");

        assert_eq!(dispatcher.runs, ["abc", "xyz"]);
        assert_eq!(
            dispatcher.inner.dispatched[3..],
            [
                Sequence::Csi(vec![vec![1]], vec![], false, 'm'),
                Sequence::Print('x'),
                Sequence::Print('y'),
                Sequence::Print('z'),
                Sequence::Print('é'),
            ]
        );
    }

    #[test]
    fn ground_after_leading_ascii() {
        let mut dispatcher = RunDispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, "a\u{85}b0123456789abcdefghé\x1b[m".as_bytes());
        parser.advance(&mut dispatcher, b"c\x85d");

        assert_eq!(dispatcher.runs, ["a", "b0123456789abcdefgh", "c", "d"]);
        let expected = [Sequence::Print('a'), Sequence::Execute(0x85), Sequence::Print('b')];
        assert_eq!(dispatcher.inner.dispatched[..3], expected);
        assert_eq!(dispatcher.inner.dispatched[21], Sequence::Print('é'));
        let tail = &dispatcher.inner.dispatched[dispatcher.inner.dispatched.len() - 3..];
        assert_eq!(tail, [Sequence::Print('c'), Sequence::Execute(0x85), Sequence::Print('d')]);
    }

    #[test]
    fn print_ascii_receives_whole_runs() {
        let mut dispatcher = RunDispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, "ab c\tdé~f\x1b[1mgh\x7fi".as_bytes());

        assert_eq!(dispatcher.runs, ["ab c", "d", "~f", "gh", "i"]);
    }

    #[test]
    fn print_text_receives_whole_runs() {
        let mut dispatcher = RunDispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, "日本 語é\u{85}ü€\x1b[1m😀\x7f¡".as_bytes());

        assert_eq!(dispatcher.texts, ["日本", "語é", "ü€", "😀", "¡"]);
        assert_eq!(dispatcher.runs, [" "]);
    }

    #[test]
    fn print_ascii_matches_printing_each_char() {
        let input = b"plain \x1b[31mred\x1b[0m t\xc3\xa9xt \xc2\xa1\xc2\x85\xc3\xa9 \xf0\x9f\x98\x80!\r\n\x7f\xc2\x85\xc3";

        for split in 0..=input.len() {
            let mut expected = Dispatcher::default();
            let mut parser = Parser::new();
            parser.advance(&mut expected, &input[..split]);
            parser.advance(&mut expected, &input[split..]);

            let mut dispatcher = RunDispatcher::default();
            let mut parser = Parser::new();
            parser.advance(&mut dispatcher, &input[..split]);
            parser.advance(&mut dispatcher, &input[split..]);

            assert_eq!(dispatcher.inner.dispatched, expected.dispatched, "split at {split}");
        }
    }

    /// Advances one byte at a time through the state machine, bypassing the
    /// fast paths that handle several bytes at once outside ground.
    fn advance_bytewise<const N: usize, P: Perform>(
        parser: &mut Parser<N>,
        performer: &mut P,
        bytes: &[u8],
    ) {
        for &byte in bytes {
            if parser.state == State::Ground {
                parser.advance(performer, &[byte]);
            } else {
                parser.change_state(performer, byte);
            }
        }
    }

    /// Sequences that exercise every exit from the CSI, DCS and OSC states.
    const TRICKY: &[&[u8]] = &[
        b"\x1b[38;2;1;2;3m\x1b[4:3mx\x1b[m",
        b"\x1b[?1049h\x1b[>4;2m\x1b[ q\x1b[1 q\x1b[1?h\x1b[1;2<m",
        b"\x1b[;;3;H\x1b[:1:2m\x1b[99999999999m\x1b[1\x7f2m",
        b"\x1b[1;\n2H\x1b[1\x1b[2J\x1b[3\x18A\x1b[3\x1aA\x1b[1\xc2\x9b2m",
        b"\x1b[1;2;3;4;5;6;7;8;9;10;11;12;13;14;15;16;17;18;19;20;21;22;23;24;25;26;27;28;29;\
          30;31;32;33;34m",
        b"\x1b[1:2:3:4:5:6:7:8:9:10:11:12:13:14:15:16:17:18:19:20:21:22:23:24:25:26:27:28:29:\
          30:31:32:33;34m",
        b"\x1bPq#0;2;0;0;0#0!12~-\n$\x7f\xff\x9c\x1bP1$r0m\x1b\\\x1bPq??\x18\x1bPq??\x1a\x1bPx\x1b[1m",
        b"\x1b]0;title\x07\x1b]8;;http://a/b;c\x1b\\\x1b]2;t\xc3\xa9\x01\x1f\x7f;\x07\x1b]1\x18\x1b]1\x1a",
        b"\x1b];;;;;;;;;;;;;;;;;;;;\x07\x1b]52;c;YWJj\x1b[1m",
    ];

    #[test]
    fn fast_paths_match_the_state_machine() {
        let input = TRICKY.concat();

        let mut expected = Dispatcher::default();
        advance_bytewise(&mut Parser::new(), &mut expected, &input);

        for split in 0..=input.len() {
            let mut dispatcher = Dispatcher::default();
            let mut parser = Parser::new();
            parser.advance(&mut dispatcher, &input[..split]);
            parser.advance(&mut dispatcher, &input[split..]);

            assert_eq!(dispatcher.dispatched, expected.dispatched, "split at {split}");
        }

        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();
        for byte in input.chunks(1) {
            parser.advance(&mut dispatcher, byte);
        }
        assert_eq!(dispatcher.dispatched, expected.dispatched, "one byte per call");
    }

    #[cfg(not(feature = "std"))]
    #[test]
    fn fast_paths_match_the_state_machine_when_the_osc_buffer_fills() {
        let input = TRICKY.concat();

        let mut expected = Dispatcher::default();
        advance_bytewise(&mut Parser::<4>::new_with_size(), &mut expected, &input);

        for split in 0..=input.len() {
            let mut dispatcher = Dispatcher::default();
            let mut parser = Parser::<4>::new_with_size();
            parser.advance(&mut dispatcher, &input[..split]);
            parser.advance(&mut dispatcher, &input[split..]);

            assert_eq!(dispatcher.dispatched, expected.dispatched, "split at {split}");
        }
    }

    #[test]
    fn test_is_idle_base() {
        const INPUT: &[u8] = b"";

        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);
        assert!(parser.is_idle());
    }

    #[test]
    fn test_is_idle_plain() {
        const INPUT: &[u8] = b"hello world";

        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, INPUT);
        assert!(parser.is_idle());
    }

    #[test]
    fn test_is_idle_utf8() {
        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        parser.advance(&mut dispatcher, b"h");
        assert!(parser.is_idle());
        parser.advance(&mut dispatcher, &"é".as_bytes()[0..1]);
        assert!(!parser.is_idle());
        parser.advance(&mut dispatcher, &"é".as_bytes()[1..2]);
        assert!(parser.is_idle());
    }

    #[test]
    fn test_is_idle_osc() {
        const PARTS: &[(&[u8], bool)] = &[
            (b"", true),
            (b"\x1b]0;ti", false),
            (b"tle", false),
            (b"\x07", true),
            (b"data", true),
        ];

        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();

        for (part, expected_is_idle) in PARTS {
            parser.advance(&mut dispatcher, part);
            assert_eq!(parser.is_idle(), *expected_is_idle);
        }
    }

    #[test]
    fn partial_utf8_split() {
        // "źdźbło"
        const INPUT: &[u8] = b"\xC5\xBAd\xC5\xBAb\xC5\x82o";

        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();
        for b in INPUT {
            parser.advance(&mut dispatcher, &[*b]);
        }

        assert_eq!(dispatcher.dispatched.len(), 6);
        assert_eq!(dispatcher.dispatched[0], Sequence::Print('ź'));
        assert_eq!(dispatcher.dispatched[1], Sequence::Print('d'));
        assert_eq!(dispatcher.dispatched[2], Sequence::Print('ź'));
        assert_eq!(dispatcher.dispatched[3], Sequence::Print('b'));
        assert_eq!(dispatcher.dispatched[4], Sequence::Print('ł'));
        assert_eq!(dispatcher.dispatched[5], Sequence::Print('o'));
    }

    #[test]
    fn partial_utf8_c1_split() {
        const INPUT: &[u8] = b"\xC2\x8D";

        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();
        for b in INPUT {
            parser.advance(&mut dispatcher, &[*b]);
        }

        assert_eq!(dispatcher.dispatched.len(), 1);
        assert_eq!(dispatcher.dispatched[0], Sequence::Execute(b'\x8D'));
    }

    #[test]
    fn partial_utf8_c1_sandwich() {
        const INPUT: &[u8] = b"\xC2\x8D\xC2a";

        let mut dispatcher = Dispatcher::default();
        let mut parser = Parser::new();
        for b in INPUT {
            parser.advance(&mut dispatcher, &[*b]);
        }

        assert_eq!(dispatcher.dispatched.len(), 3);
        assert_eq!(dispatcher.dispatched[0], Sequence::Execute(b'\x8D'));
        assert_eq!(dispatcher.dispatched[1], Sequence::Print('�'));
        assert_eq!(dispatcher.dispatched[2], Sequence::Print('a'));
    }
}
